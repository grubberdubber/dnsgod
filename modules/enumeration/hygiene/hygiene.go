// Package hygiene implements enumeration.hygiene: nameserver hygiene checks
// (open recursion, version disclosure, wildcard/NXDOMAIN hijack, answer
// consistency and DNSSEC signing).
package hygiene

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/concurrency"
	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements enumeration.hygiene.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "enumeration.hygiene" }
func (m *Module) Category() models.Category { return models.CategoryEnumeration }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierDeep }
func (m *Module) Description() string {
	return "Nameserver hygiene: open recursion, CHAOS version disclosure, wildcard/NXDOMAIN hijack, cross-NS answer consistency and DNSSEC signing."
}

type serverExchanger interface {
	ExchangeTo(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error)
}

func exchangeTo(ctx context.Context, q resolver.Querier, server string, msg *dns.Msg) (*dns.Msg, error) {
	if ex, ok := q.(serverExchanger); ok {
		return ex.ExchangeTo(ctx, server, msg, "udp")
	}
	return q.Exchange(ctx, msg)
}

func newQuery(name string, qtype uint16, rd bool, do bool) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype)
	msg.RecursionDesired = rd
	if do {
		msg.SetEdns0(1232, true)
	}
	return msg
}

type probeServer struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
}

type probeResult struct {
	Server             string   `json:"server"`
	IP                 string   `json:"ip"`
	RA                 bool     `json:"ra"`
	AA                 bool     `json:"aa"`
	Rcode              string   `json:"rcode,omitempty"`
	A                  []string `json:"a,omitempty"`
	RRSIG              bool     `json:"rrsig"`
	DNSKEY             bool     `json:"dnskey"`
	Version            string   `json:"version,omitempty"`
	RandomRcode        string   `json:"random_rcode,omitempty"`
	WildcardA          []string `json:"wildcard_a,omitempty"`
	RecursionCandidate bool     `json:"recursion_candidate"`
	Error              string   `json:"error,omitempty"`
}

// Run executes nameserver hygiene checks.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("enumeration.hygiene: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	findings := []models.Finding{}
	servers := []probeServer{}
	seen := map[string]bool{}
	addServer := func(name, ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			return
		}
		if err := deps.Guard.ValidateIP(ip); err != nil {
			return
		}
		seen[ip] = true
		servers = append(servers, probeServer{Name: name, IP: ip})
	}

	// Authoritative nameservers from NS records.
	nsAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeNS)
	for _, rr := range nsAns {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		nsName := strings.TrimSuffix(strings.ToLower(ns.Ns), ".")
		aAns, aerr := deps.Resolver.Query(ctx, nsName, dns.TypeA)
		if aerr != nil || len(aAns) == 0 {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, nsName,
				"Nameserver does not resolve",
				fmt.Sprintf("Delegated nameserver %s for %s has no A record. Clients cannot reach it directly.", nsName, domain)).
				WithEvidence(utilities.Evidence(nsName, "A", "no address record")).
				WithTag("hygiene", "nameserver"))
			continue
		}
		for _, ar := range aAns {
			if a, ok := ar.(*dns.A); ok {
				addServer(nsName, a.A.String())
			}
		}
	}

	// Explicit resolvers from options/target.
	explicit := append([]string(nil), target.Resolvers...)
	explicit = append(explicit, opts.Resolvers...)
	for _, s := range explicit {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		host := s
		if h, _, splitErr := net.SplitHostPort(s); splitErr == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		if ip := net.ParseIP(host); ip != nil {
			addServer(host, ip.String())
			continue
		}
		if err := deps.Guard.ValidateDomain(host); err != nil {
			continue
		}
		if aAns, aerr := deps.Resolver.Query(ctx, host, dns.TypeA); aerr == nil {
			for _, ar := range aAns {
				if a, ok := ar.(*dns.A); ok {
					addServer(host, a.A.String())
				}
			}
		}
	}

	if len(servers) == 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"No probeable nameservers found",
			"No NS address (or explicit resolver) inside the authorized scope could be probed.").
			WithTag("hygiene", "nameserver"))
		return utilities.Result(m.Name(), target, started, findings, map[string]any{
			"servers": []probeServer{},
			"results": []probeResult{},
		}), nil
	}

	randBytes := make([]byte, 5)
	if _, rerr := rand.Read(randBytes); rerr != nil {
		randBytes = []byte{1, 2, 3, 4, 5}
	}
	randomName := "dg-" + hex.EncodeToString(randBytes) + "." + domain

	results := make([]probeResult, len(servers))
	var mu sync.Mutex
	pool := concurrency.New(opts.ConcurrencyOrDefault(), 0)
	_ = pool.Map(ctx, len(servers), func(ctx context.Context, i int) error {
		srv := servers[i]
		res := probeResult{Server: srv.Name, IP: srv.IP}

		// A query with RD=1: reveals recursion availability and answers.
		resp, perr := exchangeTo(ctx, deps.Resolver, srv.IP, newQuery(domain, dns.TypeA, true, false))
		if perr != nil || resp == nil {
			res.Error = "exchange failed"
			if perr != nil {
				res.Error = perr.Error()
			}
			mu.Lock()
			results[i] = res
			mu.Unlock()
			return nil
		}
		res.RA = resp.RecursionAvailable
		res.AA = resp.Authoritative
		res.Rcode = dns.RcodeToString[resp.Rcode]
		for _, rr := range resp.Answer {
			switch rr := rr.(type) {
			case *dns.A:
				res.A = append(res.A, rr.A.String())
			case *dns.RRSIG:
				res.RRSIG = true
			}
		}
		sort.Strings(res.A)

		// DNSKEY present?
		if dk, derr := exchangeTo(ctx, deps.Resolver, srv.IP, newQuery(domain, dns.TypeDNSKEY, true, true)); derr == nil && dk != nil {
			for _, rr := range dk.Answer {
				if rr.Header().Rrtype == dns.TypeDNSKEY {
					res.DNSKEY = true
					break
				}
			}
		}

		// CHAOS version disclosure.
		chaos := newQuery("version.bind", dns.TypeTXT, true, false)
		chaos.Question[0].Qclass = dns.ClassCHAOS
		if cr, cerr := exchangeTo(ctx, deps.Resolver, srv.IP, chaos); cerr == nil && cr != nil {
			for _, rr := range cr.Answer {
				if t, ok := rr.(*dns.TXT); ok {
					res.Version = strings.Join(t.Txt, "")
					break
				}
			}
		}

		// Random label: wildcard / NXDOMAIN hijack check.
		if rr, rerr := exchangeTo(ctx, deps.Resolver, srv.IP, newQuery(randomName, dns.TypeA, true, false)); rerr == nil && rr != nil {
			res.RandomRcode = dns.RcodeToString[rr.Rcode]
			for _, a := range rr.Answer {
				if arec, ok := a.(*dns.A); ok {
					res.WildcardA = append(res.WildcardA, arec.A.String())
				}
			}
			sort.Strings(res.WildcardA)
			res.RecursionCandidate = res.RA && !res.AA && !rr.Authoritative && rr.Rcode == dns.RcodeNameError
		}

		mu.Lock()
		results[i] = res
		mu.Unlock()
		return nil
	})

	aByServer := map[string][]string{}
	anyDNSKEY := false
	responded := 0
	for _, res := range results {
		if res.Error != "" {
			continue
		}
		responded++
		if res.DNSKEY {
			anyDNSKEY = true
		}
		if len(res.A) > 0 {
			aByServer[res.Server] = res.A
		}
		if res.RecursionCandidate {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, res.IP,
				"Open resolver: recursion available on "+res.Server,
				fmt.Sprintf("Server %s (%s) answers recursive queries for names outside its authoritative zones (RA=1, AA=0, random label returned NXDOMAIN). Verify from an external network before reporting.", res.Server, res.IP)).
				WithEvidence(utilities.Evidence(randomName, "A", fmt.Sprintf("RA=%v AA=%v rcode=%s", res.RA, res.AA, res.RandomRcode))).
				WithStatus("potential").WithReference("CWE-406").WithTag("hygiene", "open-resolver"))
		}
		if len(res.WildcardA) > 0 {
			desc := fmt.Sprintf("Nonexistent name %s returned A records (%s). This indicates a wildcard record or NXDOMAIN hijack on %s (%s).", randomName, strings.Join(res.WildcardA, ", "), res.Server, res.IP)
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
				"Wildcard or NXDOMAIN-hijack response for nonexistent names",
				desc).
				WithEvidence(utilities.Evidence(randomName, "A", strings.Join(res.WildcardA, ", "))).
				WithTag("hygiene", "wildcard"))
		}
		if res.Version != "" {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, res.IP,
				"Server discloses version via CHAOS TXT",
				fmt.Sprintf("Server %s (%s) answers version.bind: %q.", res.Server, res.IP, res.Version)).
				WithEvidence(utilities.Evidence("version.bind", "CHAOS TXT", res.Version)).
				WithReference("CWE-200").WithTag("hygiene", "information-disclosure"))
		}
	}

	// Cross-nameserver consistency.
	if len(aByServer) >= 2 {
		firstKey := ""
		baseline := ""
		inconsistent := false
		keys := make([]string, 0, len(aByServer))
		for k := range aByServer {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			sig := strings.Join(aByServer[k], ",")
			if firstKey == "" {
				firstKey, baseline = k, sig
				continue
			}
			if sig != baseline {
				inconsistent = true
			}
		}
		if inconsistent {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
				"Inconsistent A answers across nameservers",
				fmt.Sprintf("Nameservers returned different A answer sets for %s: %s. This may indicate stale zone transfers, geo-steering or an unauthoritative server.", domain, baseline)).
				WithEvidence(utilities.Evidence(domain, "A", fmt.Sprintf("%s vs %s", firstKey, baseline))).
				WithTag("hygiene", "consistency"))
		}
	}

	if responded > 0 && !anyDNSKEY {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Zone appears unsigned (no DNSKEY)",
			fmt.Sprintf("None of the %d responding nameservers returned a DNSKEY record for %s.", responded, domain)).
			WithEvidence(utilities.Evidence(domain, "DNSKEY", "no DNSKEY in answer")).
			WithTag("hygiene", "dnssec"))
	}

	data := map[string]any{
		"servers":      servers,
		"results":      results,
		"a_by_server":  aByServer,
		"any_dnssec":   anyDNSKEY,
		"random_label": randomName,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
