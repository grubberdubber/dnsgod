// Package infrastructure implements intelligence.infrastructure: a DNS
// infrastructure map covering NS/MX/SOA, resolved addresses and SPF includes.
package infrastructure

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements intelligence.infrastructure.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "intelligence.infrastructure" }
func (m *Module) Category() models.Category { return models.CategoryIntelligence }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Infrastructure mapping: NS/MX/SOA inventory with resolved IPs, SPF include graph and lookup-limit checks."
}

// Run builds the infrastructure map.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("intelligence.infrastructure: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	nsAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeNS)
	mxAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeMX)
	soaAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeSOA)
	txtAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeTXT)

	nsHosts := []string{}
	for _, rr := range nsAns {
		if ns, ok := rr.(*dns.NS); ok {
			nsHosts = append(nsHosts, strings.TrimSuffix(strings.ToLower(ns.Ns), "."))
		}
	}
	mxHosts := []string{}
	for _, rr := range mxAns {
		if mx, ok := rr.(*dns.MX); ok {
			mxHosts = append(mxHosts, strings.TrimSuffix(strings.ToLower(mx.Mx), "."))
		}
	}
	soaInfo := ""
	for _, rr := range soaAns {
		if soa, ok := rr.(*dns.SOA); ok {
			soaInfo = fmt.Sprintf("%s serial=%d refresh=%d retry=%d expire=%d minttl=%d", soa.Ns, soa.Serial, soa.Refresh, soa.Retry, soa.Expire, soa.Minttl)
		}
	}

	resolveAll := func(hosts []string) map[string][]string {
		out := map[string][]string{}
		for _, h := range hosts {
			ans, qerr := deps.Resolver.Query(ctx, h, dns.TypeA)
			if qerr != nil {
				continue
			}
			var ips []string
			for _, rr := range ans {
				if a, ok := rr.(*dns.A); ok {
					ips = append(ips, a.A.String())
				}
			}
			if len(ips) > 0 {
				out[h] = ips
			}
		}
		return out
	}
	nsIPs := resolveAll(nsHosts)
	mxIPs := resolveAll(mxHosts)

	// SPF analysis.
	var spf string
	for _, rr := range txtAns {
		if t, ok := rr.(*dns.TXT); ok {
			val := strings.TrimSpace(strings.Join(t.Txt, ""))
			if strings.HasPrefix(strings.ToLower(val), "v=spf1") {
				spf = val
				break
			}
		}
	}
	includes := []string{}
	lookupCount := 0
	if spf != "" {
		for _, token := range strings.Fields(spf) {
			tok := strings.ToLower(token)
			switch {
			case strings.HasPrefix(tok, "include:"):
				lookupCount++
				includes = append(includes, strings.TrimSuffix(token[len("include:"):], "."))
			case tok == "a" || strings.HasPrefix(tok, "a:") || tok == "mx" || strings.HasPrefix(tok, "mx:") ||
				tok == "ptr" || strings.HasPrefix(tok, "exists:") || strings.HasPrefix(tok, "redirect="):
				lookupCount++
			}
		}
	}
	includeInfo := map[string]string{}
	for _, inc := range includes {
		ans, qerr := deps.Resolver.Query(ctx, inc, dns.TypeTXT)
		if qerr != nil {
			includeInfo[inc] = "lookup failed"
			continue
		}
		for _, rr := range ans {
			if t, ok := rr.(*dns.TXT); ok {
				val := strings.TrimSpace(strings.Join(t.Txt, ""))
				if strings.HasPrefix(strings.ToLower(val), "v=spf1") {
					includeInfo[inc] = val
					break
				}
			}
		}
	}

	findings := []models.Finding{
		models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"DNS infrastructure map",
			fmt.Sprintf("NS: %d host(s), MX: %d host(s), resolvable NS IPs: %d, resolvable MX IPs: %d, SPF includes: %d.",
				len(nsHosts), len(mxHosts), len(nsIPs), len(mxIPs), len(includes))).
			WithEvidence(utilities.Evidence(domain, "NS/MX/SOA", fmt.Sprintf("ns=%v mx=%v soa=%s", nsHosts, mxHosts, soaInfo))).
			WithTag("infrastructure", "intelligence").
			WithClassification(models.ClassificationInventory).WithAssetType("infrastructure"),
	}
	if spf != "" && lookupCount > 10 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"SPF lookup limit exceeded",
			fmt.Sprintf("The SPF policy references %d DNS lookups (limit is 10). Receivers may return PermError and not enforce the policy.", lookupCount)).
			WithEvidence(utilities.Evidence(domain, "TXT", spf)).
			WithReference("RFC 7208").WithTag("infrastructure", "email"))
	}

	sort.Strings(nsHosts)
	sort.Strings(mxHosts)
	data := map[string]any{
		"ns":               nsHosts,
		"ns_ips":           nsIPs,
		"mx":               mxHosts,
		"mx_ips":           mxIPs,
		"soa":              soaInfo,
		"spf":              spf,
		"spf_includes":     includes,
		"spf_include_txt":  includeInfo,
		"spf_lookup_count": lookupCount,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
