package dns_tunnel

import (
	"context"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func TestDNSTunnelSelfTestRoundTrip(t *testing.T) {
	g, err := scope.New([]string{"example.com"}, nil, true)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{
		Extra: map[string]string{
			"tunnel_payload": "exfil-test-payload-123",
			"tunnel_txt":     "cmd:whoami",
			"tunnel_window":  "50ms",
		},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if ok, _ := res.Data["round_trip"].(bool); !ok {
		t.Fatalf("round_trip = %v (data=%+v)", res.Data["round_trip"], res.Data)
	}
	decoded, _ := res.Data["decoded"].([]string)
	if !strings.Contains(strings.Join(decoded, ""), "exfil-test-payload-123") {
		t.Errorf("decoded = %v", decoded)
	}
	if txt, _ := res.Data["txt_received"].(string); txt != "cmd:whoami" {
		t.Errorf("txt_received = %q", txt)
	}
	if len(res.Findings) != 1 || res.Findings[0].Severity != models.SeverityMedium {
		t.Fatalf("findings = %+v, want one medium finding", res.Findings)
	}
}

func TestDNSTunnelRequiresScope(t *testing.T) {
	g, _ := scope.New([]string{"allowed.example"}, nil, true)
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
	if _, err := New().Run(ctx, models.Target{Domain: "other.example"}, models.Options{}); err == nil {
		t.Fatal("expected scope error for out-of-scope domain")
	}
}
