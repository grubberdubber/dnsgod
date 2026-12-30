// Package cname_chain implements assessment.cname_chain: follows CNAME chains
// from the target, detects loops, cross-zone hops and dangling final targets.
package cname_chain

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements assessment.cname_chain.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.cname_chain" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "CNAME chain resolver: walks alias chains, detects loops and dangling final targets, and reports chains leaving the authorized scope."
}

// Run resolves the CNAME chain for the domain.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.cname_chain: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}
	maxHops := 10
	if raw := strings.TrimSpace(opts.ExtraValue("cname_max_hops", "")); raw != "" {
		if n, perr := strconv.Atoi(raw); perr == nil && n > 0 {
			if n > 20 {
				n = 20
			}
			maxHops = n
		}
	}

	findings := []models.Finding{}
	chain := []string{domain}
	seen := map[string]bool{domain: true}
	current := domain
	loop := ""
	leftScope := ""
	finalTarget := ""
	for hop := 0; hop < maxHops; hop++ {
		if err := ctx.Err(); err != nil {
			break
		}
		ans, qerr := deps.Resolver.Query(ctx, current, dns.TypeCNAME)
		if qerr != nil || len(ans) == 0 {
			break
		}
		next := ""
		for _, rr := range ans {
			if c, ok := rr.(*dns.CNAME); ok {
				next = strings.TrimSuffix(strings.ToLower(c.Target), ".")
				break
			}
		}
		if next == "" {
			break
		}
		if seen[next] {
			loop = next
			chain = append(chain, next)
			break
		}
		seen[next] = true
		chain = append(chain, next)
		finalTarget = next
		if deps.Guard.ValidateDomain(next) != nil {
			leftScope = next
			break
		}
		current = next
	}

	ev := utilities.Evidence(domain, "CNAME", strings.Join(chain, " -> "))
	switch {
	case len(chain) <= 1:
		// No CNAME at the target: nothing specific to report here.
	case loop != "":
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"CNAME loop detected",
			fmt.Sprintf("The CNAME chain loops back to %s: %s. Resolvers cannot resolve the name; clients get SERVFAIL or timeout.", loop, strings.Join(chain, " -> "))).
			WithStatus("verified").WithConfidence(models.ConfidenceHigh).
			WithEvidence(ev).WithReference("RFC 1034", "CWE-835").WithTag("cname", "loop"))
	case leftScope != "":
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"CNAME chain leaves the authorized scope",
			fmt.Sprintf("The CNAME chain reaches %s, which is outside the authorized scope. Further resolution was not performed.", leftScope)).
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithAsset(leftScope).WithEvidence(ev).WithTag("cname"))
	default:
		aAns, _ := deps.Resolver.Query(ctx, finalTarget, dns.TypeA)
		aaaaAns, _ := deps.Resolver.Query(ctx, finalTarget, dns.TypeAAAA)
		if len(aAns) == 0 && len(aaaaAns) == 0 {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
				"CNAME chain ends in a dangling target (potential takeover)",
				fmt.Sprintf("The chain %s ends at %s, which has no A or AAAA records. If that target is unclaimed, an attacker could register it and take over the name. This is potential exposure until the target registration status is verified.", strings.Join(chain, " -> "), finalTarget)).
				WithStatus("potential").WithConfidence(models.ConfidenceMedium).
				WithAsset(finalTarget).WithEvidence(ev).
				WithRemediation("Remove or repoint the dangling CNAME, or reclaim the target name.").
				WithReference("CWE-350").WithTag("cname", "dangling", "takeover"))
		} else {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"CNAME chain resolved",
				fmt.Sprintf("The CNAME chain %s ends at %s, which resolves to an address.", strings.Join(chain, " -> "), finalTarget)).
				WithStatus("observed").WithConfidence(models.ConfidenceHigh).
				WithAsset(finalTarget).WithEvidence(ev).WithTag("cname"))
		}
	}
	data := map[string]any{"chain": chain, "final_target": finalTarget, "loop": loop, "left_scope": leftScope}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
