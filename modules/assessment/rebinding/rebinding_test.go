package rebinding

import (
	"context"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func TestRebindingWildcardFindingUsesCanonicalTitle(t *testing.T) {
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	mock := &testutil.MockQuerier{Handler: func(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
		if len(msg.Question) == 0 {
			return testutil.NXDomain(msg), nil
		}
		q := msg.Question[0]
		name := strings.TrimSuffix(q.Name, ".")
		switch {
		case name == "example.com" && q.Qtype == dns.TypeA:
			return testutil.Reply(msg, testutil.A("example.com", "198.51.100.10", 300)), nil
		case strings.HasPrefix(name, "dnsgod-rebind-") && q.Qtype == dns.TypeA:
			return testutil.Reply(msg, testutil.A(name, "198.51.100.20", 60)), nil
		default:
			return testutil.NXDomain(msg), nil
		}
	}}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: mock, Guard: g, Log: zerolog.Nop()})
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	var wildcard *models.Finding
	for i := range res.Findings {
		if res.Findings[i].Title == "Wildcard DNS response detected" {
			wildcard = &res.Findings[i]
		}
	}
	if wildcard == nil {
		t.Fatalf("expected canonical wildcard finding, got %+v", res.Findings)
	}
	wantFP := models.CanonicalFingerprint("Wildcard DNS response detected", "example.com")
	if wildcard.Fingerprint != wantFP {
		t.Errorf("fingerprint = %q, want %q", wildcard.Fingerprint, wantFP)
	}
	if res.Data["wildcard"] != true {
		t.Errorf("data wildcard = %v, want true", res.Data["wildcard"])
	}
}
