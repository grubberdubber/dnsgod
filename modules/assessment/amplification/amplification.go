// Package amplification implements assessment.amplification: DNS amplification
// exposure assessment for the target's authoritative nameservers (response
// size ratio for ANY, TXT and DNSSEC queries).
package amplification

import (
	"context"
	"fmt"
	"math"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements assessment.amplification.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.amplification" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "DNS amplification exposure: response-size ratio for ANY, TXT and DNSSEC queries against the target's nameservers."
}

type serverExchanger interface {
	ExchangeTo(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error)
}

type serverLister interface {
	Servers() []string
}

type nsLookupResult struct {
	hosts     []string
	status    string // delegated, not_delegated, nxdomain, nodata, rcode, truncated, error
	rcodeName string
	rawErr    string
}

// Run measures amplification factors on in-scope nameserver IPs.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := normalizeName(target.Domain)
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.amplification: domain target required")
	}

	warnings := []string{}
	warnSeen := map[string]bool{}
	addWarning := func(msg string) {
		msg = strings.TrimSpace(msg)
		if msg == "" || warnSeen[msg] {
			return
		}
		warnSeen[msg] = true
		warnings = append(warnings, msg)
	}
	finish := func(findings []models.Finding, data map[string]any) models.Result {
		res := utilities.Result(m.Name(), target, started, findings, data)
		if len(warnings) > 0 {
			res.Warnings = warnings
		}
		return res
	}

	findings := []models.Finding{}
	data := map[string]any{}

	if net.ParseIP(domain) != nil {
		if derr := deps.Guard.ValidateDomain(domain); derr != nil {
			if ierr := deps.Guard.ValidateIP(domain); ierr != nil {
				return models.Result{}, derr
			}
		}
		data["skipped"] = "target is an IP address; amplification assessment requires a delegated domain"
		return finish(findings, data), nil
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	exchanger, hasServerExchange := deps.Resolver.(serverExchanger)
	if !hasServerExchange {
		data["skipped"] = "resolver does not support direct server exchange"
		return finish(findings, data), nil
	}

	localResolver := localResolverAddr(deps)
	if localResolver != "" {
		data["local_resolver"] = localResolver
	}

	nsLookup := lookupNS(ctx, deps, domain)
	if ctx.Err() != nil {
		return models.Result{}, ctx.Err()
	}
	switch nsLookup.status {
	case "delegated":
		// continue
	case "not_delegated", "nxdomain":
		data["skipped"] = "no delegated NS set for target (not a delegated zone)"
		return finish(findings, data), nil
	case "error":
		msg := fmt.Sprintf("%s: NS lookup for %s failed: %s; amplification assessment skipped", m.Name(), domain, nsLookup.rawErr)
		if localResolver != "" {
			msg += fmt.Sprintf(" (local stub resolver %s may filter or time out queries)", localResolver)
		}
		addWarning(msg)
		data["skipped"] = "nameserver lookup inconclusive: " + nsLookup.rawErr
		return finish(findings, data), nil
	case "rcode":
		msg := fmt.Sprintf("%s: NS lookup for %s returned %s; amplification assessment skipped", m.Name(), domain, nsLookup.rcodeName)
		if localResolver != "" {
			msg += fmt.Sprintf(" (local stub resolver %s)", localResolver)
		}
		addWarning(msg)
		data["skipped"] = "nameserver lookup inconclusive: rcode=" + nsLookup.rcodeName
		return finish(findings, data), nil
	case "truncated":
		msg := fmt.Sprintf("%s: NS lookup for %s returned a truncated response; amplification assessment skipped", m.Name(), domain)
		if localResolver != "" {
			msg += fmt.Sprintf(" (local stub resolver %s)", localResolver)
		}
		addWarning(msg)
		data["skipped"] = "nameserver lookup inconclusive: truncated response"
		return finish(findings, data), nil
	default: // nodata
		msg := fmt.Sprintf("%s: NS lookup for %s returned no NS records; amplification assessment skipped", m.Name(), domain)
		if localResolver != "" {
			msg += fmt.Sprintf(" (local stub resolver %s may filter responses)", localResolver)
		}
		addWarning(msg)
		data["skipped"] = "no NS records returned for target"
		return finish(findings, data), nil
	}

	var servers []string
	skippedLocal := []string{}
	unresolved := []string{}
	for _, host := range nsLookup.hosts {
		ips, errs := hostIPs(ctx, deps, host)
		if len(ips) == 0 && len(errs) > 0 {
			unresolved = append(unresolved, host)
			addWarning(fmt.Sprintf("%s: could not resolve nameserver %s: %s; skipped", m.Name(), host, strings.Join(errs, "; ")))
		}
		for _, ip := range ips {
			if deps.Guard.ValidateIP(ip) != nil {
				continue
			}
			if parsed := net.ParseIP(ip); parsed != nil && (parsed.IsLoopback() || parsed.IsUnspecified()) {
				skippedLocal = append(skippedLocal, net.JoinHostPort(ip, "53"))
				addWarning(fmt.Sprintf("%s: skipping nameserver %s (%s): loopback/unspecified address is a local resolver, not an authoritative target", m.Name(), host, ip))
				continue
			}
			servers = append(servers, net.JoinHostPort(ip, "53"))
		}
	}
	if ctx.Err() != nil {
		return models.Result{}, ctx.Err()
	}
	servers = utilities.UniqueStrings(servers)
	data["servers"] = servers
	if len(skippedLocal) > 0 {
		data["skipped_local"] = utilities.UniqueStrings(skippedLocal)
	}
	if len(unresolved) > 0 {
		data["unresolved_nameservers"] = utilities.UniqueStrings(unresolved)
	}
	if len(servers) == 0 {
		if len(skippedLocal) > 0 {
			data["skipped"] = "only local/loopback nameserver addresses found; not probed"
		} else if len(unresolved) > 0 {
			data["skipped"] = "nameserver addresses could not be resolved; not probed"
		} else {
			data["skipped"] = "no nameserver IPs in scope to probe"
		}
		return finish(findings, data), nil
	}

	results := []map[string]any{}
	for _, addr := range servers {
		if err := ctx.Err(); err != nil {
			break
		}
		ip := serverIP(addr)
		entry := map[string]any{"server": addr, "ip": ip}

		// probe validates that a reply is an authoritative, non-truncated,
		// successful DNS response. Filtered, truncated or non-authoritative
		// replies are recorded as inconclusive and never produce a finding.
		probe := func(label string, q *dns.Msg) (*dns.Msg, bool) {
			resp, qerr := exchanger.ExchangeTo(ctx, addr, q, "udp")
			fail := func(reason string) (*dns.Msg, bool) {
				entry[label+"_inconclusive"] = true
				if _, exists := entry["error"]; !exists {
					entry["error"] = reason
				}
				addWarning(fmt.Sprintf("%s: %s probe for %s at %s inconclusive: %s", m.Name(), strings.ToUpper(label), domain, addr, reason))
				return nil, false
			}
			switch {
			case qerr != nil:
				return fail(qerr.Error())
			case resp == nil:
				return fail("empty response")
			case resp.Truncated:
				entry[label+"_truncated"] = true
				return fail("truncated response")
			case resp.Rcode != dns.RcodeSuccess:
				rcode := rcodeLabel(resp.Rcode)
				entry[label+"_rcode"] = rcode
				return fail("rcode=" + rcode)
			case !resp.Authoritative:
				entry[label+"_authoritative"] = false
				entry[label+"_rcode"] = rcodeLabel(resp.Rcode)
				return fail("non-authoritative response (AA=false)")
			}
			entry[label+"_authoritative"] = true
			entry[label+"_rcode"] = rcodeLabel(resp.Rcode)
			return resp, true
		}

		// 1) ANY query.
		qAny := new(dns.Msg)
		qAny.SetQuestion(dns.Fqdn(domain), dns.TypeANY)
		qAny.RecursionDesired = false
		if resp, ok := probe("any", qAny); ok {
			reqBytes := wireLen(qAny)
			respBytes := wireLen(resp)
			factor := ratio(respBytes, reqBytes)
			nonHINFO := 0
			for _, rr := range resp.Answer {
				if _, isHINFO := rr.(*dns.HINFO); !isHINFO {
					nonHINFO++
				}
			}
			entry["any_records"] = len(resp.Answer)
			entry["any_non_hinfo"] = nonHINFO
			entry["any_request_bytes"] = reqBytes
			entry["any_response_bytes"] = respBytes
			entry["any_factor"] = factor
			entry["rcode"] = rcodeLabel(resp.Rcode)
			if nonHINFO > 0 {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
					"ANY query returns resource records (amplification potential)",
					fmt.Sprintf("Nameserver %s answers ANY for %s with %d record(s) (%d bytes response vs %d bytes request, factor %.1fx). RFC 8482 recommends minimal ANY answers (HINFO). This is an amplification surface, not proof of an exploitable DoS: real impact depends on source-address spoofing, UDP exposure and response rate limiting.", addr, domain, nonHINFO, respBytes, reqBytes, factor)).
					WithAsset(ip).WithAssetType("nameserver").WithRecordType("ANY").
					WithStatus(string(models.StatusObserved)).WithConfidence(models.ConfidenceHigh).
					WithEvidence(utilities.Evidence(addr, "ANY (RD=0)", fmt.Sprintf("records=%d response=%dB request=%dB factor=%.1fx", nonHINFO, respBytes, reqBytes, factor))).
					WithReference("RFC 8482", "CWE-400").WithTag("amplification", "ddos", "any"))
			}
		}

		// 2) TXT query. Run even if ANY failed or was filtered: each probe is
		// independent.
		qTXT := new(dns.Msg)
		qTXT.SetQuestion(dns.Fqdn(domain), dns.TypeTXT)
		qTXT.RecursionDesired = false
		if resp, ok := probe("txt", qTXT); ok && len(resp.Answer) > 0 {
			reqBytes := wireLen(qTXT)
			respBytes := wireLen(resp)
			factor := ratio(respBytes, reqBytes)
			entry["txt_records"] = len(resp.Answer)
			entry["txt_request_bytes"] = reqBytes
			entry["txt_response_bytes"] = respBytes
			entry["txt_factor"] = factor
			switch {
			case factor >= 10:
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
					"High TXT response amplification potential (>=10x)",
					fmt.Sprintf("Nameserver %s returns %d TXT record(s) for %s: %d bytes response vs %d bytes request (factor %.1fx). Spoofed UDP queries can reflect this response size; this is a potential reflection surface, not a confirmed DDoS vulnerability. Check recursion policy, UDP exposure and rate limiting before assessing impact.", addr, len(resp.Answer), domain, respBytes, reqBytes, factor)).
					WithAsset(ip).WithAssetType("nameserver").WithRecordType("TXT").
					WithStatus(string(models.StatusPotential)).WithConfidence(models.ConfidenceMedium).
					WithEvidence(utilities.Evidence(addr, "TXT (RD=0)", fmt.Sprintf("records=%d response=%dB request=%dB factor=%.1fx", len(resp.Answer), respBytes, reqBytes, factor))).
					WithReference("CWE-400").WithTag("amplification", "ddos", "txt"))
			case factor >= 3:
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
					"Moderate TXT response amplification potential (3x-10x)",
					fmt.Sprintf("Nameserver %s returns a TXT response of %d bytes vs %d bytes request (factor %.1fx) for %s. Low reflection ratio; impact is limited without recursion exposure or spoofed UDP reachability.", addr, respBytes, reqBytes, factor, domain)).
					WithAsset(ip).WithAssetType("nameserver").WithRecordType("TXT").
					WithStatus(string(models.StatusPotential)).WithConfidence(models.ConfidenceHigh).
					WithEvidence(utilities.Evidence(addr, "TXT (RD=0)", fmt.Sprintf("records=%d response=%dB request=%dB factor=%.1fx", len(resp.Answer), respBytes, reqBytes, factor))).
					WithReference("CWE-400").WithTag("amplification", "ddos", "txt"))
			}
		}

		// 3) DNSSEC (DO bit) A query.
		qDNSSEC := new(dns.Msg)
		qDNSSEC.SetQuestion(dns.Fqdn(domain), dns.TypeA)
		qDNSSEC.RecursionDesired = false
		qDNSSEC.SetEdns0(1232, true)
		if resp, ok := probe("dnssec", qDNSSEC); ok && len(resp.Answer) > 0 {
			rrsigs := 0
			for _, rr := range resp.Answer {
				if _, isRRSIG := rr.(*dns.RRSIG); isRRSIG {
					rrsigs++
				}
			}
			reqBytes := wireLen(qDNSSEC)
			respBytes := wireLen(resp)
			factor := ratio(respBytes, reqBytes)
			entry["dnssec_rrsigs"] = rrsigs
			entry["dnssec_request_bytes"] = reqBytes
			entry["dnssec_response_bytes"] = respBytes
			entry["dnssec_factor"] = factor
			if rrsigs > 0 && factor >= 10 {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
					"DNSSEC responses enlarge amplification potential (>=10x)",
					fmt.Sprintf("Nameserver %s returns RRSIG records with DO=1 for %s: %d bytes response vs %d bytes request (factor %.1fx). DNSSEC signatures increase the response size; this is a size observation, not a confirmed vulnerability.", addr, domain, respBytes, reqBytes, factor)).
					WithAsset(ip).WithAssetType("nameserver").WithRecordType("A").
					WithStatus(string(models.StatusObserved)).WithConfidence(models.ConfidenceHigh).
					WithEvidence(utilities.Evidence(addr, "A +DO (RD=0)", fmt.Sprintf("rrsigs=%d response=%dB request=%dB factor=%.1fx", rrsigs, respBytes, reqBytes, factor))).
					WithReference("CWE-400").WithTag("amplification", "dnssec"))
			}
		}

		results = append(results, entry)
	}

	data["results"] = results
	return finish(findings, data), nil
}

func lookupNS(ctx context.Context, deps core.Deps, domain string) nsLookupResult {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(domain), dns.TypeNS)
	q.RecursionDesired = true
	resp, err := deps.Resolver.Exchange(ctx, q)
	if err != nil {
		return nsLookupResult{status: "error", rawErr: err.Error()}
	}
	if resp == nil {
		return nsLookupResult{status: "error", rawErr: "empty DNS response"}
	}
	if resp.Truncated {
		return nsLookupResult{status: "truncated"}
	}
	if resp.Rcode == dns.RcodeNameError {
		return nsLookupResult{status: "nxdomain", rcodeName: rcodeLabel(resp.Rcode)}
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nsLookupResult{status: "rcode", rcodeName: rcodeLabel(resp.Rcode)}
	}
	hosts := nsFromSection(resp.Answer, domain)
	if len(hosts) == 0 {
		hosts = nsFromSection(resp.Ns, domain)
	}
	if len(hosts) > 0 {
		return nsLookupResult{status: "delegated", hosts: hosts}
	}
	if soa := findSOA(resp.Ns); soa != nil {
		owner := normalizeName(soa.Hdr.Name)
		if owner != domain && isAncestor(owner, domain) {
			return nsLookupResult{status: "not_delegated"}
		}
		if owner == domain {
			return nsLookupResult{status: "nodata"}
		}
	}
	return nsLookupResult{status: "nodata"}
}

func localResolverAddr(deps core.Deps) string {
	lister, ok := deps.Resolver.(serverLister)
	if !ok {
		return ""
	}
	for _, s := range lister.Servers() {
		if resolver.IsLocalResolver(s) {
			return s
		}
	}
	return ""
}

func nsFromSection(section []dns.RR, domain string) []string {
	var hosts []string
	for _, rr := range section {
		ns, ok := rr.(*dns.NS)
		if !ok || ns == nil || normalizeName(ns.Hdr.Name) != domain {
			continue
		}
		if host := normalizeName(ns.Ns); host != "" {
			hosts = append(hosts, host)
		}
	}
	return utilities.UniqueStrings(hosts)
}

func findSOA(section []dns.RR) *dns.SOA {
	for _, rr := range section {
		if soa, ok := rr.(*dns.SOA); ok && soa != nil {
			return soa
		}
	}
	return nil
}

func normalizeName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func isAncestor(ancestor, domain string) bool {
	if ancestor == "" || domain == "" || ancestor == domain {
		return false
	}
	return strings.HasSuffix(domain, "."+ancestor)
}

func rcodeLabel(rcode int) string {
	if s, ok := dns.RcodeToString[rcode]; ok && s != "" {
		return s
	}
	return fmt.Sprintf("RCODE%d", rcode)
}

func serverIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return strings.Trim(addr, "[]")
	}
	return strings.Trim(host, "[]")
}

func hostIPs(ctx context.Context, deps core.Deps, host string) ([]string, []string) {
	var ips, errs []string
	if ans, err := deps.Resolver.Query(ctx, host, dns.TypeA); err != nil {
		errs = append(errs, fmt.Sprintf("A: %v", err))
	} else {
		for _, rr := range ans {
			if a, ok := rr.(*dns.A); ok {
				ips = append(ips, a.A.String())
			}
		}
	}
	if ans, err := deps.Resolver.Query(ctx, host, dns.TypeAAAA); err != nil {
		errs = append(errs, fmt.Sprintf("AAAA: %v", err))
	} else {
		for _, rr := range ans {
			if a, ok := rr.(*dns.AAAA); ok {
				ips = append(ips, a.AAAA.String())
			}
		}
	}
	return utilities.UniqueStrings(ips), errs
}

// wireLen returns the packed size of a DNS message in bytes.
func wireLen(msg *dns.Msg) int {
	if msg == nil {
		return 0
	}
	b, err := msg.Pack()
	if err != nil {
		return 0
	}
	return len(b)
}

func ratio(resp, req int) float64 {
	if req <= 0 {
		return 0
	}
	return math.Round(float64(resp)/float64(req)*10) / 10
}
