// Package cache_snoop implements assessment.cache_snoop: active cache snooping
// against authorized resolvers using non-recursive (RD=0) queries for in-scope
// names. A resolver that returns cached answers without recursion exposes its
// cache contents to any client that can reach it.
package cache_snoop

import (
	"context"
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

// Module implements assessment.cache_snoop.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.cache_snoop" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Active cache snooping (dnsrecon-style): sends non-recursive RD=0 queries for in-scope names to authorized resolvers and reports cached answers exposed."
}

type serverExchanger interface {
	ExchangeTo(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error)
}

// Run probes configured resolvers or the domain's nameservers.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.cache_snoop: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	warnings := []string{}
	servers := collectServers(ctx, deps, domain, opts)
	if len(servers) == 0 {
		return utilities.Result(m.Name(), target, started, []models.Finding{
			models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Cache snooping probe skipped",
				"No authorized resolver available. Pass --resolvers or --extra resolver=<IP[:port]>.").
				WithTag("assessment", "cache-snoop", "skipped"),
		}, map[string]any{"skipped": "no resolvers"}), nil
	}

	names := []string{domain}
	defaults := []string{"www", "mail", "ns1", "ns2", "api"}
	for _, d := range defaults {
		names = append(names, d+"."+domain)
	}
	if v := opts.ExtraValue("snoop_names", ""); v != "" {
		names = nil
		for _, raw := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '|' }) {
			n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
			if n == "" {
				continue
			}
			if !strings.Contains(n, ".") {
				n = n + "." + domain
			}
			names = append(names, n)
		}
		if len(names) == 0 {
			names = []string{domain}
		}
	}
	validNames := []string{}
	skippedNames := []string{}
	for _, n := range utilities.UniqueStrings(names) {
		if err := deps.Guard.ValidateDomain(n); err != nil {
			skippedNames = append(skippedNames, n)
			continue
		}
		validNames = append(validNames, n)
	}
	if len(validNames) == 0 {
		return models.Result{}, fmt.Errorf("assessment.cache_snoop: no in-scope snoop names")
	}

	exchanger, ok := deps.Resolver.(serverExchanger)
	if !ok {
		return utilities.Result(m.Name(), target, started, []models.Finding{
			models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Cache snooping probe skipped",
				"The configured resolver does not support direct server exchange.").
				WithTag("assessment", "cache-snoop", "skipped"),
		}, map[string]any{"skipped": "resolver lacks ExchangeTo"}), nil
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
		hits := []map[string]any{}
		checked := 0
		errorsCount := 0
		for _, name := range validNames {
			q := new(dns.Msg)
			q.SetQuestion(dns.Fqdn(name), dns.TypeA)
			q.RecursionDesired = false
			q.Id = dns.Id()
			qctx, cancel := context.WithTimeout(ctx, timeout)
			resp, qerr := exchanger.ExchangeTo(qctx, addr, q, "udp")
			cancel()
			if qerr != nil || resp == nil {
				errorsCount++
				continue
			}
			checked++
			rcode := dns.RcodeToString[resp.Rcode]
			if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0 {
				answers := utilities.RRsString(resp.Answer)
				hits = append(hits, map[string]any{
					"name":    name,
					"rcode":   rcode,
					"answers": answers,
				})
			}
		}
		results = append(results, map[string]any{
			"resolver": addr,
			"checked":  checked,
			"errors":   errorsCount,
			"cached":   hits,
		})
		if len(hits) > 0 {
			ev := []models.Evidence{}
			hitNames := []string{}
			for _, h := range hits {
				name, _ := h["name"].(string)
				answers, _ := h["answers"].(string)
				hitNames = append(hitNames, name)
				ev = append(ev, utilities.EvidenceDetail(addr, "A (RD=0)", name, answers))
			}
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
				"Resolver answers non-recursive queries from cache (cache snooping)",
				fmt.Sprintf("Resolver %s returned cached answers to RD=0 queries for %d in-scope name(s): %s. Any client that can query this resolver can infer recently resolved names and addresses.", addr, len(hits), strings.Join(hitNames, ", "))).
				WithStatus("verified").
				WithEvidence(ev...).
				WithRemediation("Restrict recursion to trusted clients, disable or filter RD=0 cached answers for untrusted sources, and separate authoritative and recursive resolver roles.").
				WithReference("CWE-200", "CWE-1327", "RFC 1035").
				WithTag("assessment", "cache-snoop", "cache"))
		} else {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Cache snoop probe completed without cached answers",
				fmt.Sprintf("Resolver %s did not return cached answers to %d non-recursive in-scope query(ies) (%d error(s)).", addr, checked, errorsCount)).
				WithEvidence(utilities.EvidenceDetail(addr, "A (RD=0)", "probe summary", fmt.Sprintf("checked=%d errors=%d cached=0", checked, errorsCount))).
				WithTag("assessment", "cache-snoop"))
		}
	}

	data := map[string]any{
		"domain":        domain,
		"resolvers":     servers,
		"names":         validNames,
		"skipped_names": skippedNames,
		"results":       results,
	}
	res := utilities.Result(m.Name(), target, started, findings, data)
	if len(warnings) > 0 {
		res.Warnings = warnings
	}
	return res, nil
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
