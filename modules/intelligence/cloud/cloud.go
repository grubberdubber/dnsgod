// Package cloud implements intelligence.cloud: hosting and cloud provider
// identification from CNAME targets and TXT verification records.
package cloud

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/fingerprint"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements intelligence.cloud.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "intelligence.cloud" }
func (m *Module) Category() models.Category { return models.CategoryIntelligence }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Cloud and hosting intelligence: provider fingerprints from CNAME targets and TXT verification records."
}

// Run maps providers used by the domain.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("intelligence.cloud: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	names := []string{domain}
	for _, w := range opts.Wordlist {
		w = strings.Trim(strings.ToLower(strings.TrimSpace(w)), ".")
		if w == "" {
			continue
		}
		if !strings.Contains(w, ".") {
			w = w + "." + domain
		}
		names = append(names, w)
	}
	if v := opts.ExtraValue("subdomains", ""); v != "" {
		for _, s := range strings.Split(v, ",") {
			s = strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".")
			if s == "" {
				continue
			}
			if !strings.Contains(s, ".") {
				s = s + "." + domain
			}
			names = append(names, s)
		}
	}
	names = utilities.UniqueStrings(names)

	findings := []models.Finding{}
	providers := map[string][]string{}
	cnameMap := []map[string]any{}

	for _, name := range names {
		if err := ctx.Err(); err != nil {
			break
		}
		if err := deps.Guard.ValidateDomain(name); err != nil {
			continue
		}
		ans, qerr := deps.Resolver.Query(ctx, name, dns.TypeCNAME)
		if qerr != nil {
			continue
		}
		for _, rr := range ans {
			c, ok := rr.(*dns.CNAME)
			if !ok {
				continue
			}
			targetName := strings.TrimSuffix(strings.ToLower(c.Target), ".")
			cnameMap = append(cnameMap, map[string]any{"name": name, "target": targetName})
			if provider, matched := fingerprint.MatchCNAME(targetName); matched {
				providers[provider.Name] = append(providers[provider.Name], name+" -> "+targetName)
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, name,
					"Hosting provider identified: "+provider.Name,
					fmt.Sprintf("%s is an alias (CNAME) for %s, which matches the %s provider fingerprint.", name, targetName, provider.Name)).
					WithEvidence(utilities.Evidence(name, "CNAME", targetName)).
					WithTag("cloud", "provider", "intelligence"))
			}
		}
	}

	// TXT verification records.
	txtAns, _ := deps.Resolver.Query(ctx, domain, dns.TypeTXT)
	for _, rr := range txtAns {
		t, ok := rr.(*dns.TXT)
		if !ok {
			continue
		}
		val := strings.TrimSpace(strings.Join(t.Txt, ""))
		if provider, matched := fingerprint.MatchVerification(val); matched {
			providers[provider] = append(providers[provider], "TXT verification: "+val)
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"Provider verification TXT record present: "+provider,
				"A TXT verification record for "+provider+" remains published. Verify that the third-party service is still active.").
				WithEvidence(utilities.Evidence(domain, "TXT", val)).
				WithTag("cloud", "provider", "intelligence").
				WithClassification(models.ClassificationInventory).WithAssetType("domain").WithRecordType("TXT"))
		}
	}

	providerNames := make([]string, 0, len(providers))
	for k := range providers {
		providerNames = append(providerNames, k)
	}
	sort.Strings(providerNames)

	data := map[string]any{
		"names_checked":  len(names),
		"providers":      providers,
		"provider_names": providerNames,
		"cnames":         cnameMap,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
