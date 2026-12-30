package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/registry"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func moduleNames(mods []core.Module) []string {
	out := make([]string, 0, len(mods))
	for _, m := range mods {
		out = append(out, m.Name())
	}
	return out
}

func hasModule(mods []core.Module, name string) bool {
	for _, m := range mods {
		if m.Name() == name {
			return true
		}
	}
	return false
}

func TestSelectFilteredCategories(t *testing.T) {
	reg, err := registry.New()
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	mods, err := SelectFiltered(reg, "active", Selection{Categories: []string{"assess"}})
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	if len(mods) == 0 {
		t.Fatal("expected assessment modules")
	}
	for _, m := range mods {
		if m.Category() != models.CategoryAssessment {
			t.Errorf("module %s has category %s, want assessment", m.Name(), m.Category())
		}
		if m.Mode() == models.ModeControlledAttack {
			t.Errorf("controlled module %s selected under active profile", m.Name())
		}
	}
	if !hasModule(mods, "assessment.mail") {
		t.Errorf("assessment.mail missing from %v", moduleNames(mods))
	}

	// "all" clears the category filter.
	allMods, err := SelectFiltered(reg, "active", Selection{Categories: []string{"all"}})
	if err != nil {
		t.Fatalf("select all: %v", err)
	}
	if len(allMods) <= len(mods) {
		t.Errorf("category all returned %d modules, expected more than %d", len(allMods), len(mods))
	}
}

func TestSelectFilteredPresetsAndExclude(t *testing.T) {
	reg, err := registry.New()
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	mods, err := SelectFiltered(reg, "active", Selection{Presets: []string{"mail"}})
	if err != nil {
		t.Fatalf("select preset: %v", err)
	}
	want := []string{"assessment.dane", "assessment.mail", "protocol.dns"}
	if got := moduleNames(mods); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("mail preset = %v, want %v", got, want)
	}

	// Alias resolution.
	aliasMods, err := SelectFiltered(reg, "active", Selection{Presets: []string{"email"}})
	if err != nil {
		t.Fatalf("select alias preset: %v", err)
	}
	if len(aliasMods) != len(mods) {
		t.Errorf("alias preset returned %d modules, want %d", len(aliasMods), len(mods))
	}

	// Exclude within a category.
	proto, err := SelectFiltered(reg, "active", Selection{Categories: []string{"protocol"}, Exclude: []string{"protocol.dot"}})
	if err != nil {
		t.Fatalf("select excluded: %v", err)
	}
	if hasModule(proto, "protocol.dot") {
		t.Errorf("protocol.dot should be excluded: %v", moduleNames(proto))
	}

	// Single module selection.
	one, err := SelectFiltered(reg, "custom", Selection{Modules: []string{"assessment.mail"}})
	if err != nil {
		t.Fatalf("select one: %v", err)
	}
	if len(one) != 1 || one[0].Name() != "assessment.mail" {
		t.Errorf("single module selection = %v", moduleNames(one))
	}

	// Attack preset needs the attack profile.
	if _, err := SelectFiltered(reg, "active", Selection{Presets: []string{"attack"}}); err == nil || !strings.Contains(err.Error(), "controlled-attack") {
		t.Errorf("attack preset under active profile: err = %v, want controlled-attack error", err)
	}
	attackMods, err := SelectFiltered(reg, "attack", Selection{Presets: []string{"attack"}})
	if err != nil {
		t.Fatalf("attack preset under attack profile: %v", err)
	}
	if len(attackMods) != 4 {
		t.Errorf("attack preset modules = %d, want 4", len(attackMods))
	}
	for _, m := range attackMods {
		if m.Mode() != models.ModeControlledAttack {
			t.Errorf("attack preset included non-attack module %s", m.Name())
		}
	}
}

func TestSelectFilteredErrors(t *testing.T) {
	reg, err := registry.New()
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	cases := []struct {
		name string
		sel  Selection
		want string
	}{
		{"bad category", Selection{Categories: []string{"nope"}}, "unknown category"},
		{"bad preset", Selection{Presets: []string{"nope"}}, "unknown preset"},
		{"bad module", Selection{Modules: []string{"no.such"}}, "unknown module"},
		{"bad exclude", Selection{Exclude: []string{"no.such"}}, "exclude"},
		{"empty result", Selection{Categories: []string{"attacks"}}, "no modules selected"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := SelectFiltered(reg, "active", tc.sel)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestParseCategory(t *testing.T) {
	cases := map[string]models.Category{
		"enum":        models.CategoryEnumeration,
		"ENUMERATION": models.CategoryEnumeration,
		"proto":       models.CategoryProtocol,
		"assess":      models.CategoryAssessment,
		"attack":      models.CategoryAttacks,
		"intel":       models.CategoryIntelligence,
		"all":         "",
	}
	for in, want := range cases {
		got, err := ParseCategory(in)
		if err != nil || got != want {
			t.Errorf("ParseCategory(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseCategory("wat"); err == nil {
		t.Error("expected error for unknown category")
	}
}

type severitiesModule struct{}

func (severitiesModule) Name() string              { return "test.severities" }
func (severitiesModule) Category() models.Category { return models.CategoryAssessment }
func (severitiesModule) Mode() models.Mode         { return models.ModeAssessment }
func (severitiesModule) Tier() models.Tier         { return models.TierActive }
func (severitiesModule) Description() string       { return "emits one finding per severity" }
func (severitiesModule) Run(_ context.Context, tgt models.Target, _ models.Options) (models.Result, error) {
	findings := []models.Finding{
		models.NewFinding("test.severities", models.CategoryAssessment, models.SeverityInfo, tgt.Domain, "info finding", "d"),
		models.NewFinding("test.severities", models.CategoryAssessment, models.SeverityLow, tgt.Domain, "low finding", "d"),
		models.NewFinding("test.severities", models.CategoryAssessment, models.SeverityHigh, tgt.Domain, "high finding", "d"),
	}
	return models.Result{Module: "test.severities", Target: tgt, Findings: findings}, nil
}

func TestCriticalPresets(t *testing.T) {
	reg, err := registry.New()
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	for _, name := range []string{"hijack", "amplification", "cert"} {
		if _, ok := Presets[name]; !ok {
			t.Errorf("preset %q missing", name)
		}
		mods, serr := SelectFiltered(reg, "active", Selection{Presets: []string{name}})
		if serr != nil {
			t.Errorf("preset %q: %v", name, serr)
			continue
		}
		if len(mods) == 0 {
			t.Errorf("preset %q selected no modules", name)
		}
	}
	hijack, err := SelectFiltered(reg, "active", Selection{Presets: []string{"hijack"}})
	if err != nil {
		t.Fatalf("hijack preset: %v", err)
	}
	for _, want := range []string{"assessment.registrar", "assessment.delegation", "assessment.caa", "assessment.takeover"} {
		if !hasModule(hijack, want) {
			t.Errorf("hijack preset missing %s", want)
		}
	}
	enum, err := SelectFiltered(reg, "active", Selection{Presets: []string{"enum"}})
	if err != nil {
		t.Fatalf("enum preset: %v", err)
	}
	if !hasModule(enum, "enumeration.wildcard") {
		t.Error("enum preset missing enumeration.wildcard")
	}
}

func TestMinSeverityFilter(t *testing.T) {
	reg := core.NewRegistry()
	if err := reg.Register(severitiesModule{}); err != nil {
		t.Fatalf("register: %v", err)
	}
	guard, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	base := ScanRequest{
		Target:   models.Target{Domain: "example.com"},
		Profile:  "custom",
		Guard:    guard,
		Resolver: &testutil.MockQuerier{},
		Modules:  []string{"test.severities"},
		Registry: reg,
	}

	req := base
	req.Options.MinSeverity = "medium"
	res, err := Run(context.Background(), req)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Severity != models.SeverityHigh {
		t.Errorf("findings after min-severity medium = %+v, want only high", res.Findings)
	}
	if len(res.ModuleResults) != 1 || len(res.ModuleResults[0].Findings) != 1 {
		t.Errorf("module result findings were not filtered: %+v", res.ModuleResults)
	}

	req.Options.MinSeverity = "nope"
	if _, err := Run(context.Background(), req); err == nil {
		t.Error("expected error for invalid min severity")
	}
}
