// Package engine orchestrates module selection, execution and scan profiles.
package engine

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/concurrency"
	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

// Profile defines which tiers a scan runs and whether attack modules run.
type Profile struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Tiers       []models.Tier `json:"tiers"`
	Attack      bool          `json:"attack"`
	Concurrency int           `json:"concurrency"`
}

// Profiles are the built-in scan profiles.
var Profiles = map[string]Profile{
	"passive": {
		Name:        "passive",
		Description: "Read-only and external sources only. No active probing.",
		Tiers:       []models.Tier{models.TierPassive},
		Concurrency: 8,
	},
	"active": {
		Name:        "active",
		Description: "Passive plus direct DNS queries and assessment checks.",
		Tiers:       []models.Tier{models.TierPassive, models.TierActive},
		Concurrency: 8,
	},
	"deep": {
		Name:        "deep",
		Description: "Passive, active plus deep enumeration (permutations, walking).",
		Tiers:       []models.Tier{models.TierPassive, models.TierActive, models.TierDeep},
		Concurrency: 12,
	},
	"attack": {
		Name:        "attack",
		Description: "Full controlled-attack harnesses; requires explicit scope.",
		Tiers:       []models.Tier{models.TierPassive, models.TierActive, models.TierDeep, models.TierAttack},
		Attack:      true,
		Concurrency: 8,
	},
	"custom": {
		Name:        "custom",
		Description: "Explicit module selection; attack modules need the attack profile.",
		Tiers:       []models.Tier{models.TierPassive, models.TierActive, models.TierDeep},
		Concurrency: 8,
	},
}

// ProfileNames returns the built-in profile names sorted.
func ProfileNames() []string {
	out := make([]string, 0, len(Profiles))
	for n := range Profiles {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ScanRequest is a complete scan specification.
type ScanRequest struct {
	Target     models.Target
	Profile    string
	Guard      *scope.Guard
	Resolver   resolver.Querier
	Options    models.Options
	Modules    []string
	Categories []string
	Presets    []string
	Exclude    []string
	Logger     zerolog.Logger
	Registry   *core.Registry
	// OnProgress, when set, is called after each module finishes, serialized
	// across workers.
	OnProgress func(Progress)
	// Events, when set, receives lifecycle and finding events during the scan.
	// The engine never closes the channel; the caller owns it and must consume
	// it to avoid applying backpressure. Sends abort on context cancellation.
	Events chan<- Event
}

// Progress is a live snapshot of an executing scan.
type Progress struct {
	ModulesDone  int           `json:"modules_done"`
	ModulesTotal int           `json:"modules_total"`
	Module       string        `json:"module"`
	Errors       int           `json:"errors"`
	Elapsed      time.Duration `json:"elapsed_ns"`
}

// ScanResult aggregates every module result of a scan.
type ScanResult struct {
	Target        models.Target    `json:"target"`
	Profile       string           `json:"profile"`
	Scope         string           `json:"scope"`
	StartedAt     time.Time        `json:"started_at"`
	FinishedAt    time.Time        `json:"finished_at"`
	Findings      []models.Finding `json:"findings"`
	ModuleResults []models.Result  `json:"module_results"`
	Errors        []string         `json:"errors,omitempty"`
	Warnings      []string         `json:"warnings,omitempty"`
}

// Select returns the modules matching the profile and optional explicit list.
func Select(reg *core.Registry, profile string, only []string) ([]core.Module, error) {
	return SelectFiltered(reg, profile, Selection{Modules: only})
}

// Run executes a scan.
func Run(ctx context.Context, req ScanRequest) (ScanResult, error) {
	if req.Guard == nil || !req.Guard.HasScope() {
		return ScanResult{}, fmt.Errorf("engine: an explicit authorized scope is required")
	}
	if req.Resolver == nil {
		return ScanResult{}, fmt.Errorf("engine: resolver is required")
	}
	if req.Registry == nil {
		return ScanResult{}, fmt.Errorf("engine: registry is required")
	}
	p, ok := Profiles[req.Profile]
	if !ok {
		return ScanResult{}, fmt.Errorf("engine: unknown profile %q", req.Profile)
	}
	if err := req.Guard.ValidateTarget(req.Target.Domain, req.Target.IPs, req.Target.CIDRs); err != nil {
		return ScanResult{}, err
	}
	minRank := 0
	if req.Options.MinSeverity != "" {
		minSev, ok := models.ParseSeverity(req.Options.MinSeverity)
		if !ok {
			return ScanResult{}, fmt.Errorf("engine: invalid min severity %q (use info, low, medium, high, critical)", req.Options.MinSeverity)
		}
		minRank = models.SeverityRank(minSev)
	}
	mods, err := SelectFiltered(req.Registry, req.Profile, Selection{
		Modules:    req.Modules,
		Categories: req.Categories,
		Presets:    req.Presets,
		Exclude:    req.Exclude,
	})
	if err != nil {
		return ScanResult{}, err
	}

	res := ScanResult{
		Target:        req.Target,
		Profile:       req.Profile,
		Scope:         req.Guard.Describe(),
		StartedAt:     time.Now().UTC(),
		Findings:      []models.Finding{},
		ModuleResults: make([]models.Result, len(mods)),
	}
	logger := req.Logger
	if logger.GetLevel() == zerolog.NoLevel {
		logger = zerolog.Nop()
	}
	conc := req.Options.Concurrency
	if conc <= 0 {
		conc = p.Concurrency
	}
	if conc <= 0 {
		conc = 10
	}
	pool := concurrency.New(conc, req.Options.Rate)
	moduleErrs := make([]string, len(mods))
	var progressMu sync.Mutex
	modulesDone, errorCount := 0, 0
	emitEvent(ctx, req.Events, Event{Type: EventScanStarted, Time: res.StartedAt})

	_ = pool.Map(ctx, len(mods), func(ctx context.Context, i int) error {
		m := mods[i]
		start := time.Now()
		emitEvent(ctx, req.Events, Event{Type: EventModuleStarted, Module: m.Name(), Time: start.UTC()})
		deps := core.Deps{
			Resolver: req.Resolver,
			Guard:    req.Guard,
			Log:      logger.With().Str("module", m.Name()).Logger(),
		}
		mctx := core.WithDeps(ctx, deps)
		if req.Options.ModuleTimeout > 0 {
			var cancel context.CancelFunc
			mctx, cancel = context.WithTimeout(mctx, req.Options.ModuleTimeout)
			defer cancel()
		}
		out, runErr := m.Run(mctx, req.Target, req.Options)
		finish := time.Now().UTC()
		if runErr != nil {
			moduleErrs[i] = fmt.Sprintf("%s: %v", m.Name(), runErr)
			out = models.Result{
				Module:     m.Name(),
				Target:     req.Target,
				StartedAt:  start.UTC(),
				FinishedAt: finish,
				Err:        runErr.Error(),
			}
		}
		if out.Module == "" {
			out.Module = m.Name()
		}
		if out.StartedAt.IsZero() {
			out.StartedAt = start.UTC()
		}
		if out.FinishedAt.IsZero() {
			out.FinishedAt = finish
		}
		if out.Duration == 0 {
			out.Duration = out.FinishedAt.Sub(out.StartedAt)
		}
		if out.Findings == nil {
			out.Findings = []models.Finding{}
		}
		out.Findings = DeduplicateFindings(out.Findings)
		for j := range out.Findings {
			finding := out.Findings[j]
			if minRank > 0 && models.SeverityRank(finding.Severity) < minRank {
				continue
			}
			emitEvent(ctx, req.Events, Event{
				Type:    EventFinding,
				Module:  m.Name(),
				Finding: &finding,
				Time:    finding.Timestamp,
			})
		}
		emitEvent(ctx, req.Events, Event{
			Type:     EventModuleFinished,
			Module:   m.Name(),
			Error:    out.Err,
			Warnings: out.Warnings,
			Duration: out.Duration,
			Time:     finish,
		})
		res.ModuleResults[i] = out
		progressMu.Lock()
		modulesDone++
		if out.Err != "" {
			errorCount++
		}
		done := modulesDone
		errs := errorCount
		elapsed := time.Since(res.StartedAt)
		if req.OnProgress != nil {
			req.OnProgress(Progress{
				ModulesDone:  done,
				ModulesTotal: len(mods),
				Module:       m.Name(),
				Errors:       errs,
				Elapsed:      elapsed,
			})
		}
		progressMu.Unlock()
		return nil
	})
	// If the parent context was cancelled, surface it.
	if err := ctx.Err(); err != nil {
		return res, err
	}

	for i := range res.ModuleResults {
		if moduleErrs[i] != "" {
			res.Errors = append(res.Errors, moduleErrs[i])
		}
		for _, w := range res.ModuleResults[i].Warnings {
			if w != "" {
				res.Warnings = append(res.Warnings, w)
			}
		}
		res.ModuleResults[i].Findings = DeduplicateFindings(res.ModuleResults[i].Findings)
		res.Findings = append(res.Findings, res.ModuleResults[i].Findings...)
	}
	// Merge equivalent findings (same normalized title and affected asset)
	// across modules and observations, keeping all evidence, sources and
	// occurrence counts. Distinct affected assets are never collapsed.
	res.Findings = DeduplicateFindings(res.Findings)
	if minRank > 0 {
		kept := make([]models.Finding, 0, len(res.Findings))
		for _, f := range res.Findings {
			if models.SeverityRank(f.Severity) >= minRank {
				kept = append(kept, f)
			}
		}
		res.Findings = kept
		for i := range res.ModuleResults {
			mf := make([]models.Finding, 0, len(res.ModuleResults[i].Findings))
			for _, f := range res.ModuleResults[i].Findings {
				if models.SeverityRank(f.Severity) >= minRank {
					mf = append(mf, f)
				}
			}
			res.ModuleResults[i].Findings = mf
		}
	}

	// Deterministic ordering: highest severity first, then module, then title.
	sort.SliceStable(res.Findings, func(i, j int) bool {
		ri, rj := models.SeverityRank(res.Findings[i].Severity), models.SeverityRank(res.Findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if res.Findings[i].Module != res.Findings[j].Module {
			return res.Findings[i].Module < res.Findings[j].Module
		}
		return res.Findings[i].Title < res.Findings[j].Title
	})
	res.FinishedAt = time.Now().UTC()
	emitEvent(ctx, req.Events, Event{
		Type:     EventScanFinished,
		Time:     res.FinishedAt,
		Findings: len(res.Findings),
	})
	return res, nil
}
