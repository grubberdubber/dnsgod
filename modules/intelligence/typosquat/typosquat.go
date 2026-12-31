// Package typosquat implements intelligence.typosquat: passive generation of
// dnstwist-style lookalike domain candidates for defensive monitoring.
package typosquat

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	tsq "github.com/grubberdubber/dnsgod/pkg/typosquat"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements intelligence.typosquat.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "intelligence.typosquat" }
func (m *Module) Category() models.Category { return models.CategoryIntelligence }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierPassive }
func (m *Module) Description() string {
	return "Generate dnstwist-style typosquatting/homoglyph variants for brand monitoring (no lookalike resolution by default)."
}

func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("intelligence.typosquat: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}
	genOpts := tsq.Options{
		IncludeSubdomains: strings.EqualFold(opts.ExtraValue("include_subdomains", "false"), "true"),
	}
	if v := strings.TrimSpace(opts.ExtraValue("max_per_fuzzer", "")); v != "" {
		if n, perr := strconv.Atoi(v); perr == nil && n > 0 {
			genOpts.MaxPerFuzzer = n
		}
	}
	variants := tsq.Generate(domain, genOpts)
	byFuzzer := map[string]int{}
	list := make([]map[string]string, 0, len(variants))
	for _, v := range variants {
		byFuzzer[v.Fuzzer]++
		list = append(list, map[string]string{"domain": v.Domain, "fuzzer": v.Fuzzer})
	}
	findings := []models.Finding{}
	if len(variants) > 0 {
		sample := make([]string, 0, 10)
		for i, v := range variants {
			if i >= 10 {
				break
			}
			sample = append(sample, v.Domain)
		}
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Typosquatting candidates generated",
			fmt.Sprintf("%d lookalike domain candidate(s) generated for defensive monitoring. Full list in result data. Sample: %s.", len(variants), strings.Join(sample, ", "))).
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithEvidence(utilities.EvidenceDetail("typosquat", "generator", "candidates", len(variants))).
			WithTag("brand", "typosquat", "monitoring").
			WithClassification(models.ClassificationInventory).WithAssetType("domain"))
	}
	data := map[string]any{
		"domain":        domain,
		"variant_count": len(variants),
		"by_fuzzer":     byFuzzer,
		"variants":      list,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
