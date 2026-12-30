// Package dane implements assessment.dane: TLSA record discovery and DANE
// consistency checks.
package dane

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements assessment.dane.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.dane" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "DANE/TLSA assessment: discovers TLSA records (default 443, configurable ports), validates usage/selector/matching fields and checks DNSSEC signing."
}

// Run executes DANE checks.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.dane: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	ports := []string{"443"}
	if v := opts.ExtraValue("dane_ports", ""); v != "" {
		ports = nil
		for _, p := range strings.Split(v, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				ports = append(ports, p)
			}
		}
	}

	findings := []models.Finding{}
	var records []map[string]any
	signed := false

	// Zone DNSSEC status.
	dkMsg := new(dns.Msg)
	dkMsg.SetQuestion(dns.Fqdn(domain), dns.TypeDNSKEY)
	dkMsg.RecursionDesired = true
	dkMsg.SetEdns0(1232, true)
	if dkResp, derr := deps.Resolver.Exchange(ctx, dkMsg); derr == nil && dkResp != nil {
		for _, rr := range dkResp.Answer {
			if rr.Header().Rrtype == dns.TypeDNSKEY {
				signed = true
				break
			}
		}
	}
	hasTLSA := false
	namesTested := []string{}

	for _, port := range ports {
		if err := ctx.Err(); err != nil {
			break
		}
		name := "_" + port + "._tcp." + domain
		namesTested = append(namesTested, name)
		if err := deps.Guard.ValidateDomain(name); err != nil {
			continue
		}
		ans, qerr := deps.Resolver.Query(ctx, name, dns.TypeTLSA)
		if qerr != nil {
			continue
		}
		for _, rr := range ans {
			tlsa, ok := rr.(*dns.TLSA)
			if !ok {
				continue
			}
			hasTLSA = true
			cert := tlsa.Certificate
			prefix := cert
			if len(prefix) > 32 {
				prefix = prefix[:32]
			}
			entry := map[string]any{
				"name":            name,
				"port":            port,
				"usage":           tlsa.Usage,
				"selector":        tlsa.Selector,
				"matching_type":   tlsa.MatchingType,
				"usage_name":      usageName(tlsa.Usage),
				"selector_name":   selectorName(tlsa.Selector),
				"matching_name":   matchingName(tlsa.MatchingType),
				"certificate_len": len(cert),
				"raw":             rr.String(),
			}
			records = append(records, entry)

			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, name,
				"TLSA record published",
				fmt.Sprintf("%s has TLSA usage=%d (%s), selector=%d (%s), matching=%d (%s).", name, tlsa.Usage, usageName(tlsa.Usage), tlsa.Selector, selectorName(tlsa.Selector), tlsa.MatchingType, matchingName(tlsa.MatchingType))).
				WithEvidence(utilities.Evidence(name, "TLSA", rr.String())).
				WithReference("RFC 6698", "RFC 7671").WithTag("dane", "tlsa"))

			if tlsa.Usage > 3 {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, name,
					"TLSA record has unknown certificate usage",
					fmt.Sprintf("%s has TLSA usage %d outside the defined range 0-3 (RFC 6698). Validators will treat the record as unusable.", name, tlsa.Usage)).
					WithEvidence(utilities.Evidence(name, "TLSA", rr.String())).
					WithReference("RFC 6698").WithTag("dane", "tlsa"))
			}
			if tlsa.Selector > 1 {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, name,
					"TLSA record has unknown selector",
					fmt.Sprintf("%s has TLSA selector %d outside the defined range 0-1.", name, tlsa.Selector)).
					WithEvidence(utilities.Evidence(name, "TLSA", rr.String())).
					WithReference("RFC 6698").WithTag("dane", "tlsa"))
			}
			if tlsa.MatchingType > 2 {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, name,
					"TLSA record has unknown matching type",
					fmt.Sprintf("%s has TLSA matching type %d outside the defined range 0-2.", name, tlsa.MatchingType)).
					WithEvidence(utilities.Evidence(name, "TLSA", rr.String())).
					WithReference("RFC 6698").WithTag("dane", "tlsa"))
			}
			if len(strings.TrimSpace(cert)) == 0 {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, name,
					"TLSA record has empty certificate association data",
					fmt.Sprintf("%s has a TLSA record with empty certificate data; the record cannot be used for validation.", name)).
					WithEvidence(utilities.Evidence(name, "TLSA", rr.String())).
					WithTag("dane", "tlsa"))
			}
		}
	}

	if hasTLSA && !signed {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
			"TLSA records published without DNSSEC",
			fmt.Sprintf("TLSA records exist below %s, but the zone has no DNSKEY record. DANE requires DNSSEC validation; without it, clients cannot trust the TLSA data and may fail closed or ignore it.", domain)).
			WithEvidence(utilities.Evidence(domain, "DNSKEY", "no DNSKEY in answer")).
			WithReference("RFC 6698", "RFC 7671").WithTag("dane", "dnssec"))
	}
	if !hasTLSA {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"No TLSA records published (DANE not configured)",
			fmt.Sprintf("Checked %s; no TLSA records were found. The zone does not publish DANE authentication data for the tested ports.", strings.Join(namesTested, ", "))).
			WithReference("RFC 6698").WithTag("dane", "tlsa"))
	}

	data := map[string]any{
		"names_tested": namesTested,
		"records":      records,
		"record_count": len(records),
		"dnskey":       signed,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func usageName(u uint8) string {
	switch u {
	case 0:
		return "PKIX-TA"
	case 1:
		return "PKIX-EE"
	case 2:
		return "DANE-TA"
	case 3:
		return "DANE-EE"
	default:
		return "unknown"
	}
}

func selectorName(s uint8) string {
	switch s {
	case 0:
		return "full-certificate"
	case 1:
		return "subject-public-key-info"
	default:
		return "unknown"
	}
}

func matchingName(mt uint8) string {
	switch mt {
	case 0:
		return "exact"
	case 1:
		return "SHA-256"
	case 2:
		return "SHA-512"
	default:
		return "unknown"
	}
}
