// Package cache_security implements assessment.cache_security: recursion
// exposure, cache snooping preconditions and CHAOS disclosure on resolvers.
package cache_security

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements assessment.cache_security.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.cache_security" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Resolver cache security: recursion exposure, open resolver behaviour, cache snooping preconditions and CHAOS disclosure."
}

type serverExchanger interface {
	ExchangeTo(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error)
}

// Run assesses the target's nameservers and operator-supplied resolvers.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.cache_security: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	// Build resolver list: explicit resolvers or the domain's nameserver IPs.
	var serverAddrs []string
	if len(opts.Resolvers) > 0 {
		for _, r := range opts.Resolvers {
			host, port, serr := net.SplitHostPort(strings.TrimSpace(r))
			if serr != nil {
				host = strings.TrimSpace(r)
				port = "53"
			}
			if ip := net.ParseIP(host); ip != nil {
				if err := deps.Guard.ValidateIP(ip.String()); err == nil {
					serverAddrs = append(serverAddrs, net.JoinHostPort(ip.String(), port))
				}
				continue
			}
			ans, qerr := deps.Resolver.Query(ctx, host, dns.TypeA)
			if qerr != nil {
				continue
			}
			for _, rr := range ans {
				if a, ok := rr.(*dns.A); ok {
					if err := deps.Guard.ValidateIP(a.A.String()); err == nil {
						serverAddrs = append(serverAddrs, net.JoinHostPort(a.A.String(), port))
					}
				}
			}
		}
	}
	if len(serverAddrs) == 0 {
		nsAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeNS)
		for _, rr := range nsAns {
			ns, ok := rr.(*dns.NS)
			if !ok {
				continue
			}
			host := strings.TrimSuffix(strings.ToLower(ns.Ns), ".")
			ans, qerr := deps.Resolver.Query(ctx, host, dns.TypeA)
			if qerr != nil {
				continue
			}
			for _, arr := range ans {
				if a, ok := arr.(*dns.A); ok {
					if err := deps.Guard.ValidateIP(a.A.String()); err == nil {
						serverAddrs = append(serverAddrs, net.JoinHostPort(a.A.String(), "53"))
					}
				}
			}
		}
	}
	serverAddrs = utilities.UniqueStrings(serverAddrs)
	if len(serverAddrs) == 0 {
		return utilities.Result(m.Name(), target, started, nil, map[string]any{"skipped": "no resolvers to assess"}), nil
	}

	exchanger, hasServerExchange := deps.Resolver.(serverExchanger)
	findings := []models.Finding{}
	results := []map[string]any{}

	for _, addr := range serverAddrs {
		if err := ctx.Err(); err != nil {
			break
		}
		res := map[string]any{"resolver": addr}
		var queryResp *dns.Msg
		if hasServerExchange {
			// Recursive query for a random in-scope name.
			q := new(dns.Msg)
			q.SetQuestion(dns.Fqdn(fmt.Sprintf("dnsgod-cache-%d.%s", time.Now().UnixNano(), domain)), dns.TypeA)
			q.RecursionDesired = true
			if resp, qerr := exchanger.ExchangeTo(ctx, addr, q, "udp"); qerr == nil && resp != nil {
				queryResp = resp
				res["recursion_available"] = resp.RecursionAvailable
				res["authoritative"] = resp.Authoritative
				res["rcode"] = dns.RcodeToString[resp.Rcode]
			} else if qerr != nil {
				res["error"] = qerr.Error()
			}
			// CHAOS version probe.
			cm := new(dns.Msg)
			cm.Question = []dns.Question{{Name: "version.bind.", Qtype: dns.TypeTXT, Qclass: dns.ClassCHAOS}}
			if cresp, cerr := exchanger.ExchangeTo(ctx, addr, cm, "udp"); cerr == nil && cresp != nil {
				for _, rr := range cresp.Answer {
					if t, ok := rr.(*dns.TXT); ok {
						version := strings.Join(t.Txt, "")
						res["chaos_version"] = version
						findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
							"CHAOS class information disclosed on resolver",
							fmt.Sprintf("Resolver %s discloses its version via version.bind: %s.", addr, version)).
							WithEvidence(utilities.Evidence(addr, "TXT/CHAOS version.bind", version)).
							WithReference("CWE-200").WithTag("cache-security", "information-disclosure"))
					}
				}
			}
		}

		if queryResp != nil && queryResp.RecursionAvailable {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
				"Recursive queries accepted by nameserver",
				fmt.Sprintf("Resolver %s answers recursive queries (RA flag set). If this server is authoritative for %s, recursion should be restricted to trusted clients.", addr, domain)).
				WithEvidence(utilities.Evidence(addr, "A (RD=1)", fmt.Sprintf("RA=%t AA=%t rcode=%s", queryResp.RecursionAvailable, queryResp.Authoritative, dns.RcodeToString[queryResp.Rcode]))).
				WithReference("CWE-1327").WithTag("cache-security", "recursion"))
		}
		results = append(results, res)
	}

	data := map[string]any{
		"resolvers":      serverAddrs,
		"results":        results,
		"exchanges_done": hasServerExchange,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
