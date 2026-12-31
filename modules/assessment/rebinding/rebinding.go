// Package rebinding implements assessment.rebinding: checks DNS records for
// DNS-rebinding preconditions (low TTL, multiple records, private answers,
// wildcard behaviour).
package rebinding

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

// Module implements assessment.rebinding.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.rebinding" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "DNS rebinding precondition checks: very low TTLs, multiple A records, private/special IP answers and wildcard records."
}

// Run assesses rebinding preconditions.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.rebinding: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	aAns, aErr := deps.Resolver.Query(ctx, domain, dns.TypeA)
	if aErr != nil {
		return models.Result{}, fmt.Errorf("assessment.rebinding: A query failed: %w", aErr)
	}
	aaaaAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeAAAA)

	var ips []string
	ttls := []uint32{}
	special := []string{}
	for _, rr := range aAns {
		if a, ok := rr.(*dns.A); ok {
			ips = append(ips, a.A.String())
			ttls = append(ttls, a.Hdr.Ttl)
			if isSpecial(a.A) {
				special = append(special, a.A.String())
			}
		}
	}
	for _, rr := range aaaaAns {
		if a, ok := rr.(*dns.AAAA); ok {
			ips = append(ips, a.AAAA.String())
			ttls = append(ttls, a.Hdr.Ttl)
			if isSpecial(a.AAAA) {
				special = append(special, a.AAAA.String())
			}
		}
	}

	findings := []models.Finding{}
	minTTL := uint32(0)
	for i, t := range ttls {
		if i == 0 || t < minTTL {
			minTTL = t
		}
	}

	if len(ttls) > 0 {
		if minTTL <= 30 {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Low TTL record (rebinding precondition)",
				fmt.Sprintf("The domain resolves with a minimum TTL of %d second(s). Short TTLs are a precondition that lets a zone alternate answers quickly; this alone does not demonstrate a rebinding vulnerability.", minTTL)).
				WithStatus("observed").WithConfidence(models.ConfidenceHigh).
				WithEvidence(utilities.Evidence(domain, "A", utilities.RRsString(aAns))).
				WithReference("CWE-350").WithTag("rebinding", "precondition"))
		}
	}

	if len(special) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"Private or special IP address published (potential rebinding exposure)",
			"The domain publishes private, loopback or link-local addresses: "+strings.Join(special, ", ")+". Applications that trust this name can be steered toward internal services; impact depends on the client and network controls (potential exposure, not a verified application vulnerability).").
			WithStatus("potential").WithConfidence(models.ConfidenceMedium).
			WithEvidence(utilities.Evidence(domain, "A/AAAA", strings.Join(special, ", "))).
			WithReference("CWE-350", "CWE-918").WithTag("rebinding", "exposure"))
	}

	if len(ips) > 1 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Multiple address records returned (rebinding precondition)",
			fmt.Sprintf("The name returns %d address record(s). Multiple answers are a precondition for several rebinding and round-robin techniques, not a vulnerability by itself.", len(ips))).
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithEvidence(utilities.Evidence(domain, "A/AAAA", strings.Join(ips, ", "))).
			WithTag("rebinding", "precondition"))
	}

	// Wildcard check. Use the same canonical title/asset as
	// enumeration.wildcard so both modules merge into one finding via dedup.
	rnd := fmt.Sprintf("dnsgod-rebind-%d.%s", time.Now().UnixNano(), domain)
	wildAns, _ := deps.Resolver.Query(ctx, rnd, dns.TypeA)
	isWildcard := len(wildAns) > 0
	if isWildcard {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Wildcard DNS response detected",
			"Random labels under the domain resolve (wildcard). A catch-all wildcard can mask dangling records, subdomain takeovers and false positives in enumeration; filter results against the wildcard signature.").
			WithEvidence(utilities.Evidence(rnd, "A", utilities.RRsString(wildAns))).
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithTag("wildcard", "rebinding"))
	}

	data := map[string]any{
		"ips":      ips,
		"min_ttl":  minTTL,
		"a":        utilities.RRsString(aAns),
		"aaaa":     utilities.RRsString(aaaaAns),
		"wildcard": isWildcard,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func isSpecial(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}
