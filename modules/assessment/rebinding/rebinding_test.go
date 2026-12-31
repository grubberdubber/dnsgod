package rebinding

import (
	"context"
	"net"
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

func TestRebindingPreconditions(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|A": {
			testutil.A("example.com", "10.0.0.5", 5),
			testutil.A("example.com", "203.0.113.10", 5),
		},
		"example.com|AAAA": {
			&dns.AAAA{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 5}, AAAA: net.ParseIP("::1")},
		},
	})}
	// Add a wildcard answer for any random name using a custom handler wrapper.
	wild := &wildcardQuerier{MockQuerier: mock, domain: "example.com"}
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: wild, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	want := map[string]models.Severity{
		"Low TTL record":                 models.SeverityInfo,
		"Private or special IP":          models.SeverityMedium,
		"Multiple address records":       models.SeverityInfo,
		"Wildcard DNS response detected": models.SeverityInfo,
	}
	for _, f := range res.Findings {
		for key, sev := range want {
			if strings.Contains(f.Title, key) {
				if f.Severity != sev {
					t.Errorf("%s severity = %s, want %s", key, f.Severity, sev)
				}
				delete(want, key)
			}
		}
	}
	if len(want) > 0 {
		t.Errorf("missing findings: %+v; got %+v", want, res.Findings)
	}
	if w, _ := res.Data["wildcard"].(bool); !w {
		t.Errorf("wildcard = %v, want true", res.Data["wildcard"])
	}
	if ttl, _ := res.Data["min_ttl"].(uint32); ttl != 5 {
		t.Errorf("min_ttl = %v, want 5", res.Data["min_ttl"])
	}
}

type wildcardQuerier struct {
	*testutil.MockQuerier
	domain string
}

func (w *wildcardQuerier) Query(ctx context.Context, name string, qtype uint16) ([]dns.RR, error) {
	if qtype == dns.TypeA && strings.HasPrefix(name, "dnsgod-rebind-") && strings.HasSuffix(name, "."+w.domain) {
		return []dns.RR{testutil.A(name, "203.0.113.99", 60)}, nil
	}
	return w.MockQuerier.Query(ctx, name, qtype)
}

func TestRebindingScopeRejection(t *testing.T) {
	g, _ := scope.New([]string{"allowed.example"}, nil, false)
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
	if _, err := New().Run(ctx, models.Target{Domain: "other.example"}, models.Options{}); err == nil {
		t.Fatal("expected scope error")
	}
}
