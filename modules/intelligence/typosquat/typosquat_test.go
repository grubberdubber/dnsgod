package typosquat

import (
	"context"
	"testing"

	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func testCtx(t *testing.T) context.Context {
	t.Helper()
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
}

func TestTyposquatModuleGeneratesInventory(t *testing.T) {
	res, err := New().Run(testCtx(t), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	count, _ := res.Data["variant_count"].(int)
	if count < 50 {
		t.Errorf("variant_count = %d, want many", count)
	}
	if len(res.Findings) != 1 || res.Findings[0].EffectiveClassification() != models.ClassificationInventory {
		t.Errorf("findings = %+v, want one inventory finding", res.Findings)
	}
	if len(res.Findings[0].Evidence) != 1 {
		t.Errorf("expected evidence on summary finding")
	}
}
