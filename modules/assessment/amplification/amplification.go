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

// Run measures amplification factors on in-scope nameserver IPs.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.amplification: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	findings := []models.Finding{}
	data := map[string]any{}

	exchanger, hasServerExchange := deps.Resolver.(serverExchanger)
	if !hasServerExchange {
		data["skipped"] = "resolver does not support direct server exchange"
		return utilities.Result(m.Name(), target, started, findings, data), nil
	}

	nsAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeNS)
	var servers []string
	for _, rr := range nsAns {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(ns.Ns), ".")
		if host == "" {
			continue
		}
		ips := hostIPs(ctx, deps, host)
		for _, ip := range ips {
			if deps.Guard.ValidateIP(ip) == nil {
				servers = append(servers, net.JoinHostPort(ip, "53"))
			}
		}
	}
	servers = utilities.UniqueStrings(servers)
	data["servers"] = servers
	if len(servers) == 0 {
		data["skipped"] = "no nameserver IPs in scope to probe"
		return utilities.Result(m.Name(), target, started, findings, data), nil
	}

	results := []map[string]any{}
	for _, addr := range servers {
		if err := ctx.Err(); err != nil {
			break
		}
		entry := map[string]any{"server": addr}

		// 1) ANY query.
		qAny := new(dns.Msg)
		qAny.SetQuestion(dns.Fqdn(domain), dns.TypeANY)
		qAny.RecursionDesired = false
		if resp, qerr := exchanger.ExchangeTo(ctx, addr, qAny, "udp"); qerr != nil {
			entry["error"] = qerr.Error()
			results = append(results, entry)
			continue
		} else if resp != nil {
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
			entry["rcode"] = dns.RcodeToString[resp.Rcode]
			if nonHINFO > 0 {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
					"ANY query returns resource records (amplification potential)",
					fmt.Sprintf("Nameserver %s answers ANY for %s with %d record(s) (%d bytes response vs %d bytes request, factor %.1fx). RFC 8482 recommends minimal ANY answers (HINFO). This is an amplification surface, not proof of an exploitable DoS: real impact depends on source-address spoofing, UDP exposure and response rate limiting.", addr, domain, nonHINFO, respBytes, reqBytes, factor)).
					WithStatus("observed").WithConfidence(models.ConfidenceHigh).
					WithEvidence(utilities.Evidence(addr, "ANY (RD=0)", fmt.Sprintf("records=%d response=%dB request=%dB factor=%.1fx", nonHINFO, respBytes, reqBytes, factor))).
					WithReference("RFC 8482", "CWE-400").WithTag("amplification", "ddos", "any"))
			}
		}

		// 2) TXT query.
		qTXT := new(dns.Msg)
		qTXT.SetQuestion(dns.Fqdn(domain), dns.TypeTXT)
		qTXT.RecursionDesired = false
		if resp, qerr := exchanger.ExchangeTo(ctx, addr, qTXT, "udp"); qerr == nil && resp != nil && len(resp.Answer) > 0 {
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
					WithStatus("potential").WithConfidence(models.ConfidenceMedium).
					WithEvidence(utilities.Evidence(addr, "TXT (RD=0)", fmt.Sprintf("records=%d response=%dB request=%dB factor=%.1fx", len(resp.Answer), respBytes, reqBytes, factor))).
					WithReference("CWE-400").WithTag("amplification", "ddos", "txt"))
			case factor >= 3:
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
					"Moderate TXT response amplification potential (3x-10x)",
					fmt.Sprintf("Nameserver %s returns a TXT response of %d bytes vs %d bytes request (factor %.1fx) for %s. Low reflection ratio; impact is limited without recursion exposure or spoofed UDP reachability.", addr, respBytes, reqBytes, factor, domain)).
					WithStatus("potential").WithConfidence(models.ConfidenceHigh).
					WithEvidence(utilities.Evidence(addr, "TXT (RD=0)", fmt.Sprintf("records=%d response=%dB request=%dB factor=%.1fx", len(resp.Answer), respBytes, reqBytes, factor))).
					WithReference("CWE-400").WithTag("amplification", "ddos", "txt"))
			}
		}

		// 3) DNSSEC (DO bit) A query.
		qDNSSEC := new(dns.Msg)
		qDNSSEC.SetQuestion(dns.Fqdn(domain), dns.TypeA)
		qDNSSEC.RecursionDesired = false
		qDNSSEC.SetEdns0(1232, true)
		if resp, qerr := exchanger.ExchangeTo(ctx, addr, qDNSSEC, "udp"); qerr == nil && resp != nil && len(resp.Answer) > 0 {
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
					WithStatus("observed").WithConfidence(models.ConfidenceHigh).
					WithEvidence(utilities.Evidence(addr, "A +DO (RD=0)", fmt.Sprintf("rrsigs=%d response=%dB request=%dB factor=%.1fx", rrsigs, respBytes, reqBytes, factor))).
					WithReference("CWE-400").WithTag("amplification", "dnssec"))
			}
		}

		results = append(results, entry)
	}

	data["results"] = results
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func hostIPs(ctx context.Context, deps core.Deps, host string) []string {
	var ips []string
	if ans, err := deps.Resolver.Query(ctx, host, dns.TypeA); err == nil {
		for _, rr := range ans {
			if a, ok := rr.(*dns.A); ok {
				ips = append(ips, a.A.String())
			}
		}
	}
	if ans, err := deps.Resolver.Query(ctx, host, dns.TypeAAAA); err == nil {
		for _, rr := range ans {
			if a, ok := rr.(*dns.AAAA); ok {
				ips = append(ips, a.AAAA.String())
			}
		}
	}
	return utilities.UniqueStrings(ips)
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
