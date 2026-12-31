// Package certificates implements intelligence.certificates: Certificate
// Transparency inventory (issuers, hostnames, expiry) via crt.sh.
package certificates

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/modules/enumeration/passive"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements intelligence.certificates.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "intelligence.certificates" }
func (m *Module) Category() models.Category { return models.CategoryIntelligence }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierPassive }
func (m *Module) Description() string {
	return "Certificate Transparency intelligence: issuer inventory, unique hostnames and certificates nearing expiry (crt.sh, CertSpotter fallback)."
}

// Run builds the certificate inventory.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("intelligence.certificates: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	entries, source, err := passive.FetchCTWithSource(ctx, domain, opts.TimeoutOrDefault()*3)
	if err != nil {
		return models.Result{}, fmt.Errorf("intelligence.certificates: %w", err)
	}
	names := passive.SubdomainsFromCT(domain, entries)

	issuers := map[string]int{}
	expiringSoon := []map[string]any{}
	now := time.Now().UTC()
	seenExpiring := map[string]bool{}
	for _, e := range entries {
		issuer := strings.TrimSpace(e.IssuerName)
		if issuer != "" {
			issuers[issuer]++
		}
		na := parseCertTime(e.NotAfter)
		if !na.IsZero() && na.After(now) && na.Before(now.Add(30*24*time.Hour)) {
			name := strings.TrimSpace(e.CommonName)
			if name == "" {
				name = strings.TrimSpace(strings.Split(e.NameValue, "\n")[0])
			}
			key := name + "|" + e.Serial
			if !seenExpiring[key] {
				seenExpiring[key] = true
				expiringSoon = append(expiringSoon, map[string]any{
					"name": name, "not_after": na.Format(time.RFC3339), "serial": e.Serial,
				})
			}
		}
	}

	issuerNames := make([]string, 0, len(issuers))
	for k := range issuers {
		issuerNames = append(issuerNames, k)
	}
	sort.Strings(issuerNames)

	ctQuery := "crt.sh ?q=%." + domain
	if source == "certspotter" {
		ctQuery = "certspotter domain=" + domain
	}
	findings := []models.Finding{
		models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Certificate Transparency inventory",
			fmt.Sprintf("%s returned %d certificate entry(ies), %d unique hostname(s) and %d issuer(s).", source, len(entries), len(names), len(issuers))).
			WithEvidence(utilities.EvidenceDetail(ctQuery, "CT", "summary", fmt.Sprintf("entries=%d hostnames=%d issuers=%d", len(entries), len(names), len(issuers)))).
			WithTag("certificates", "ct", "intelligence"),
	}
	if len(expiringSoon) > 0 {
		lines := make([]string, 0, len(expiringSoon))
		for _, c := range expiringSoon {
			lines = append(lines, fmt.Sprintf("%s (expires %s)", c["name"], c["not_after"]))
		}
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"Certificate expiring within 30 days",
			fmt.Sprintf("%d certificate(s) in CT logs expire within 30 days: %s.", len(expiringSoon), strings.Join(lines, "; "))).
			WithEvidence(utilities.Evidence(domain, "CT notAfter", strings.Join(lines, " | "))).
			WithTag("certificates", "expiry"))
	}

	data := map[string]any{
		"source":        source,
		"entries":       len(entries),
		"hostnames":     names,
		"issuers":       issuers,
		"expiring_soon": expiringSoon,
		"issuer_names":  issuerNames,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func parseCertTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
