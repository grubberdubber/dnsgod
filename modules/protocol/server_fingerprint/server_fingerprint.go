// Package server_fingerprint implements protocol.server_fingerprint: fpdns-style
// nameserver fingerprinting via CHAOS TXT identity probes, EDNS NSID, EDNS
// version handling and TCP reachability against authorized servers.
package server_fingerprint

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements protocol.server_fingerprint.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "protocol.server_fingerprint" }
func (m *Module) Category() models.Category { return models.CategoryProtocol }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Nameserver fingerprinting (fpdns-style): CHAOS version/hostname/id disclosure, EDNS NSID, EDNS version handling and TCP reachability on authorized resolvers."
}

type serverExchanger interface {
	ExchangeTo(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error)
}

// Run fingerprints configured resolvers or the domain's nameservers.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("protocol.server_fingerprint: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}
	exchanger, ok := deps.Resolver.(serverExchanger)
	if !ok {
		return utilities.Result(m.Name(), target, started, []models.Finding{
			models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Server fingerprinting skipped",
				"The configured resolver does not support direct server exchange.").
				WithTag("protocol", "fingerprint", "skipped"),
		}, map[string]any{"skipped": "resolver lacks ExchangeTo"}), nil
	}

	servers := collectServers(ctx, deps, domain, opts)
	if len(servers) == 0 {
		return utilities.Result(m.Name(), target, started, []models.Finding{
			models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Server fingerprinting skipped",
				"No authorized nameserver or resolver available. Pass --resolvers or --extra resolver=<IP[:port]>.").
				WithTag("protocol", "fingerprint", "skipped"),
		}, map[string]any{"skipped": "no servers"}), nil
	}

	timeout := opts.TimeoutOrDefault()
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	findings := []models.Finding{}
	results := []map[string]any{}
	for _, addr := range servers {
		if err := ctx.Err(); err != nil {
			break
		}
		r := fingerprintServer(ctx, exchanger, addr, domain, timeout)
		results = append(results, r)

		version, _ := r["version"].(string)
		hostname, _ := r["hostname"].(string)
		serverID, _ := r["server_id"].(string)
		nsid, _ := r["nsid"].(string)
		ednsRcode, _ := r["edns_version1_rcode"].(string)
		tcpOK, _ := r["tcp_ok"].(bool)
		udpOK, _ := r["udp_ok"].(bool)

		summary := fmt.Sprintf("Server %s: version=%q hostname=%q id=%q nsid=%q EDNS1=%s TCP=%t",
			addr, version, hostname, serverID, nsid, ednsRcode, tcpOK)
		ev := []models.Evidence{
			utilities.EvidenceDetail(addr, "fingerprint", "summary", summary),
		}
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Nameserver fingerprint collected", summary).
			WithEvidence(ev...).
			WithTag("protocol", "fingerprint"))

		if hostname != "" || serverID != "" {
			fields := []string{}
			if hostname != "" {
				fields = append(fields, "hostname.bind="+hostname)
			}
			if serverID != "" {
				fields = append(fields, "id.server="+serverID)
			}
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
				"Nameserver identity disclosed via CHAOS class",
				fmt.Sprintf("Server %s discloses internal identity through CHAOS TXT queries: %s. This aids attacker reconnaissance of naming and infrastructure.", addr, strings.Join(fields, ", "))).
				WithEvidence(utilities.Evidence(addr, "TXT/CHAOS", strings.Join(fields, ", "))).
				WithRemediation("Set version.bind, hostname.bind and id.server to a neutral value or refuse CHAOS queries.").
				WithReference("CWE-200").
				WithTag("protocol", "fingerprint", "information-disclosure"))
		}
		if udpOK && !tcpOK {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
				"Nameserver did not answer TCP query",
				fmt.Sprintf("Server %s answered UDP but not TCP for an in-scope query. TCP is required for large answers, DNSSEC and zone transfers; failures can indicate filtering or an unreliable server.", addr)).
				WithEvidence(utilities.EvidenceDetail(addr, "A (TCP)", "tcp", "no response or error")).
				WithTag("protocol", "fingerprint", "tcp"))
		}
	}

	data := map[string]any{
		"domain":  domain,
		"servers": servers,
		"results": results,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func fingerprintServer(ctx context.Context, ex serverExchanger, addr, domain string, timeout time.Duration) map[string]any {
	r := map[string]any{
		"server":              addr,
		"version":             "",
		"hostname":            "",
		"server_id":           "",
		"nsid":                "",
		"edns_version1_rcode": "",
		"tcp_ok":              false,
		"udp_ok":              false,
	}
	probe := func(msg *dns.Msg, network string) (*dns.Msg, error) {
		pctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return ex.ExchangeTo(pctx, addr, msg, network)
	}

	// CHAOS identity probes: one timeout per probe so one silent name does not
	// starve the remaining checks.
	if v, err := chaosTXT(ctx, ex, addr, "version.bind.", timeout); err == nil {
		r["version"] = v
	}
	if v, err := chaosTXT(ctx, ex, addr, "hostname.bind.", timeout); err == nil {
		r["hostname"] = v
	}
	if v, err := chaosTXT(ctx, ex, addr, "id.server.", timeout); err == nil {
		r["server_id"] = v
	}

	// EDNS NSID probe.
	nsidMsg := new(dns.Msg)
	nsidMsg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	nsidMsg.RecursionDesired = true
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.SetUDPSize(1232)
	opt.Option = append(opt.Option, &dns.EDNS0_NSID{Code: dns.EDNS0NSID})
	nsidMsg.Extra = append(nsidMsg.Extra, opt)
	if resp, err := probe(nsidMsg, "udp"); err == nil && resp != nil {
		r["udp_ok"] = true
		if ropt := resp.IsEdns0(); ropt != nil {
			for _, o := range ropt.Option {
				if ns, ok := o.(*dns.EDNS0_NSID); ok {
					if decoded, derr := hex.DecodeString(ns.Nsid); derr == nil {
						r["nsid"] = string(decoded)
					} else {
						r["nsid"] = ns.Nsid
					}
					r["nsid_hex"] = ns.Nsid
				}
			}
		}
	}

	// EDNS version 1 probe: compliant servers reply BADVERS.
	edns1 := new(dns.Msg)
	edns1.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	edns1.RecursionDesired = true
	opt1 := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt1.SetUDPSize(1232)
	opt1.SetVersion(1)
	edns1.Extra = append(edns1.Extra, opt1)
	if resp, err := probe(edns1, "udp"); err == nil && resp != nil {
		name := dns.RcodeToString[resp.Rcode]
		if resp.Rcode == dns.RcodeBadVers {
			name = "BADVERS"
		}
		if name == "" {
			name = fmt.Sprintf("RCODE%d", resp.Rcode)
		}
		r["edns_version1_rcode"] = name
	}

	// TCP reachability probe.
	tcpMsg := new(dns.Msg)
	tcpMsg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	tcpMsg.RecursionDesired = true
	if resp, err := probe(tcpMsg, "tcp"); err == nil && resp != nil {
		r["tcp_ok"] = true
	}
	return r
}

func chaosTXT(ctx context.Context, ex serverExchanger, addr, name string, timeout time.Duration) (string, error) {
	msg := new(dns.Msg)
	msg.Id = dns.Id()
	msg.RecursionDesired = false
	msg.Question = []dns.Question{{Name: name, Qtype: dns.TypeTXT, Qclass: dns.ClassCHAOS}}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := ex.ExchangeTo(pctx, addr, msg, "udp")
	if err != nil || resp == nil {
		if err != nil {
			return "", err
		}
		return "", fmt.Errorf("empty response")
	}
	for _, rr := range resp.Answer {
		if t, ok := rr.(*dns.TXT); ok {
			return strings.Join(t.Txt, ""), nil
		}
	}
	return "", fmt.Errorf("no TXT answer")
}

func collectServers(ctx context.Context, deps core.Deps, domain string, opts models.Options) []string {
	var specs []string
	for _, r := range opts.Resolvers {
		if strings.TrimSpace(r) != "" {
			specs = append(specs, strings.TrimSpace(r))
		}
	}
	if v := opts.ExtraValue("resolver", ""); v != "" {
		specs = append(specs, strings.TrimSpace(v))
	}
	addrs := []string{}
	for _, spec := range specs {
		host, port, err := net.SplitHostPort(spec)
		if err != nil {
			host, port = spec, "53"
		}
		if pnum, perr := strconv.Atoi(port); perr != nil || pnum < 1 || pnum > 65535 {
			continue
		}
		if net.ParseIP(host) == nil {
			resolved := ""
			for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
				ans, qerr := deps.Resolver.Query(ctx, host, qt)
				if qerr != nil {
					continue
				}
				for _, rr := range ans {
					switch v := rr.(type) {
					case *dns.A:
						resolved = v.A.String()
					case *dns.AAAA:
						resolved = v.AAAA.String()
					}
					if resolved != "" {
						break
					}
				}
				if resolved != "" {
					break
				}
			}
			host = resolved
		}
		if net.ParseIP(host) == nil {
			continue
		}
		if err := deps.Guard.ValidateIP(host); err != nil {
			continue
		}
		addrs = append(addrs, net.JoinHostPort(host, port))
	}
	if len(addrs) > 0 {
		return utilities.UniqueStrings(addrs)
	}
	nsAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeNS)
	for _, rr := range nsAns {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(ns.Ns), ".")
		for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
			ans, qerr := deps.Resolver.Query(ctx, host, qt)
			if qerr != nil {
				continue
			}
			for _, arr := range ans {
				ip := ""
				switch v := arr.(type) {
				case *dns.A:
					ip = v.A.String()
				case *dns.AAAA:
					ip = v.AAAA.String()
				}
				if ip != "" && deps.Guard.ValidateIP(ip) == nil {
					addrs = append(addrs, net.JoinHostPort(ip, "53"))
				}
			}
		}
	}
	return utilities.UniqueStrings(addrs)
}
