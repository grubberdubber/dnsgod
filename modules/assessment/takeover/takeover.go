// Package takeover implements assessment.takeover: dangling CNAME/NS
// detection with provider fingerprinting. Findings are marked "potential"
// unless the operator verifies claimability out-of-band.
package takeover

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/fingerprint"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements assessment.takeover.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.takeover" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Subdomain and email takeover assessment: dangling CNAME/NS/MX detection with hosting-provider fingerprints (potential findings, never auto-verified)."
}

// Run evaluates takeover candidates.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.takeover: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	names := []string{domain}
	if v := opts.ExtraValue("subdomains", ""); v != "" {
		for _, s := range strings.Split(v, ",") {
			s = strings.TrimSpace(strings.ToLower(s))
			if s == "" {
				continue
			}
			if !strings.Contains(s, ".") {
				s = s + "." + domain
			}
			names = append(names, s)
		}
	}
	for _, w := range opts.Wordlist {
		w = strings.TrimSpace(strings.ToLower(w))
		if w == "" {
			continue
		}
		if !strings.Contains(w, ".") {
			w = w + "." + domain
		}
		names = append(names, w)
	}
	names = utilities.UniqueStrings(names)

	findings := []models.Finding{}
	cnameData := []map[string]any{}

	for _, name := range names {
		if err := ctx.Err(); err != nil {
			break
		}
		if err := deps.Guard.ValidateDomain(name); err != nil {
			continue
		}
		chain, cerr := cnameChain(ctx, deps, name)
		if cerr != nil || len(chain) == 0 {
			continue
		}
		final := chain[len(chain)-1]
		dangling := !resolves(ctx, deps, final)
		provider, matched := fingerprint.MatchCNAME(final)
		entry := map[string]any{
			"name":     name,
			"chain":    chain,
			"final":    final,
			"dangling": dangling,
			"provider": "",
		}
		if matched {
			entry["provider"] = provider.Name
		}
		cnameData = append(cnameData, entry)

		if !dangling {
			continue
		}
		evidence := []models.Evidence{
			utilities.Evidence(name, "CNAME", strings.Join(chain, " -> ")),
			utilities.Evidence(final, "A/AAAA", "no address record returned"),
		}
		if matched {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, name,
				"Potential subdomain takeover via dangling CNAME ("+provider.Name+")",
				fmt.Sprintf("%s points via CNAME to %s, which is a %s target and currently does not resolve. Confirm claimability by attempting to register the resource on %s. Risk: %s.",
					name, final, provider.Name, provider.Name, provider.TakeoverRisk)).
				WithStatus("potential").
				WithEvidence(evidence...).
				WithReference("CWE-350", "OWASP: Subdomain Takeover").WithTag("takeover", "dangling-cname"))
		} else {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, name,
				"Dangling CNAME target",
				fmt.Sprintf("%s points via CNAME to %s, which does not resolve. No known provider fingerprint matched; verify whether the target can be registered.", name, final)).
				WithStatus("potential").
				WithEvidence(evidence...).
				WithReference("CWE-350").WithTag("takeover", "dangling-cname"))
		}
	}

	// Dangling NS delegation check.
	nsAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeNS)
	danglingNS := []string{}
	for _, rr := range nsAns {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(ns.Ns), ".")
		if !resolves(ctx, deps, host) {
			danglingNS = append(danglingNS, host)
		}
	}
	if len(danglingNS) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"Dangling NS delegation",
			"Delegation references nameservers that do not resolve: "+strings.Join(danglingNS, ", ")+". Abandoned nameservers can enable delegation takeover if the hostname can be registered.").
			WithStatus("potential").
			WithEvidence(utilities.Evidence(domain, "NS", strings.Join(danglingNS, ", "))).
			WithReference("CWE-350").WithTag("takeover", "dangling-ns"))
	}

	// Dangling MX check (email takeover).
	mxAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeMX)
	danglingMX := []string{}
	for _, rr := range mxAns {
		mx, ok := rr.(*dns.MX)
		if !ok {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(mx.Mx), ".")
		if host == "" || host == "." {
			continue
		}
		if !resolves(ctx, deps, host) {
			danglingMX = append(danglingMX, host)
		}
	}
	danglingMX = utilities.UniqueStrings(danglingMX)
	if len(danglingMX) > 0 {
		providerName := ""
		for _, host := range danglingMX {
			if p, matched := fingerprint.MatchCNAME(host); matched {
				providerName = p.Name
				break
			}
		}
		title := "Potential email takeover via dangling MX"
		if providerName != "" {
			title = "Potential email takeover via dangling MX (" + providerName + ")"
		}
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
			title,
			fmt.Sprintf("MX records for %s point to mail exchangers that do not resolve: %s. An attacker who registers or claims those hostnames can receive or intercept email for the domain. Confirm out-of-band before claiming.", domain, strings.Join(danglingMX, ", "))).
			WithStatus("potential").
			WithEvidence(utilities.Evidence(domain, "MX", strings.Join(danglingMX, ", "))).
			WithReference("CWE-350").
			WithTag("takeover", "dangling-mx", "email"))
	}

	data := map[string]any{
		"names_checked": names,
		"cnames":        cnameData,
		"dangling_ns":   danglingNS,
		"dangling_mx":   danglingMX,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func cnameChain(ctx context.Context, deps core.Deps, name string) ([]string, error) {
	var chain []string
	cur := name
	seen := map[string]bool{cur: true}
	for i := 0; i < 10; i++ {
		ans, err := deps.Resolver.Query(ctx, cur, dns.TypeCNAME)
		if err != nil {
			return chain, err
		}
		var next string
		for _, rr := range ans {
			if c, ok := rr.(*dns.CNAME); ok {
				next = strings.TrimSuffix(strings.ToLower(c.Target), ".")
			}
		}
		if next == "" || seen[next] {
			break
		}
		seen[next] = true
		chain = append(chain, next)
		cur = next
	}
	return chain, nil
}

func resolves(ctx context.Context, deps core.Deps, name string) bool {
	a, _ := deps.Resolver.Query(ctx, name, dns.TypeA)
	if len(a) > 0 {
		return true
	}
	aaaa, _ := deps.Resolver.Query(ctx, name, dns.TypeAAAA)
	return len(aaaa) > 0
}
