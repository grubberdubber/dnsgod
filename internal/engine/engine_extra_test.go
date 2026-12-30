package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

type slowModule struct{}

func (slowModule) Name() string              { return "test.slow" }
func (slowModule) Category() models.Category { return models.CategoryAssessment }
func (slowModule) Mode() models.Mode         { return models.ModeAssessment }
func (slowModule) Tier() models.Tier         { return models.TierActive }
func (slowModule) Description() string       { return "test module that blocks until the context is done" }
func (slowModule) Run(ctx context.Context, _ models.Target, _ models.Options) (models.Result, error) {
	select {
	case <-time.After(5 * time.Second):
		return models.Result{}, nil
	case <-ctx.Done():
		return models.Result{}, ctx.Err()
	}
}

func TestModuleTimeout(t *testing.T) {
	reg := core.NewRegistry()
	if err := reg.Register(slowModule{}); err != nil {
		t.Fatalf("register: %v", err)
	}
	guard, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	start := time.Now()
	res, err := Run(context.Background(), ScanRequest{
		Target:   models.Target{Domain: "example.com"},
		Profile:  "custom",
		Guard:    guard,
		Resolver: &testutil.MockQuerier{},
		Options:  models.Options{ModuleTimeout: 100 * time.Millisecond, Concurrency: 1},
		Modules:  []string{"test.slow"},
		Registry: reg,
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("module timeout did not cut the run short: %v", elapsed)
	}
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "test.slow") {
		t.Errorf("expected a module timeout error, got %v", res.Errors)
	}
	if len(res.ModuleResults) != 1 || res.ModuleResults[0].Err == "" {
		t.Errorf("expected module result error to be recorded: %+v", res.ModuleResults)
	}
}

func TestScanRateDoesNotDropModules(t *testing.T) {
	reg := core.NewRegistry()
	if err := reg.Register(slowModule{}); err != nil {
		t.Fatalf("register: %v", err)
	}
	guard, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	res, err := Run(context.Background(), ScanRequest{
		Target:   models.Target{Domain: "example.com"},
		Profile:  "custom",
		Guard:    guard,
		Resolver: &testutil.MockQuerier{},
		Options:  models.Options{ModuleTimeout: 30 * time.Millisecond, Rate: 1000},
		Modules:  []string{"test.slow"},
		Registry: reg,
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.ModuleResults) != 1 {
		t.Errorf("module results = %d, want 1", len(res.ModuleResults))
	}
}
