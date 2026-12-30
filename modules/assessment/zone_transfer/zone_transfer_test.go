package zone_transfer

import (
	"context"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func TestZoneTransferScopeRejection(t *testing.T) {
	guard, err := scope.New([]string{"other.com"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{
		Resolver: &testutil.MockQuerier{},
		Guard:    guard,
		Log:      zerolog.Nop(),
	})
	_, err = New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{Timeout: time.Second})
	if err == nil {
		t.Fatal("expected scope error")
	}
}

func TestZoneTransferNoNS(t *testing.T) {
	guard, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{
		Resolver: &testutil.MockQuerier{}, // default NXDOMAIN, no NS records
		Guard:    guard,
		Log:      zerolog.Nop(),
	})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("expected no findings without NS records, got %+v", res.Findings)
	}
	if _, ok := res.Data["skipped"]; !ok {
		t.Errorf("expected skipped marker in data, got %+v", res.Data)
	}
}

func TestZoneTransferRequiresDomain(t *testing.T) {
	guard, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{
		Resolver: &testutil.MockQuerier{},
		Guard:    guard,
		Log:      zerolog.Nop(),
	})
	if _, err := New().Run(ctx, models.Target{}, models.Options{}); err == nil {
		t.Fatal("expected error for empty domain")
	}
}
