package wildcard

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

func testCtx(t *testing.T, mock *testutil.MockQuerier) context.Context {
	t.Helper()
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return core.WithDeps(context.Background(), core.Deps{Resolver: mock, Guard: g, Log: zerolog.Nop()})
}

func hasTitle(rs models.Result, sub string) *models.Finding {
	for i := range rs.Findings {
		if strings.Contains(rs.Findings[i].Title, sub) {
			return &rs.Findings[i]
		}
	}
	return nil
}

func TestWildcardNoCatchAll(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|A": {testutil.A("example.com", "198.51.100.10", 300)},
	})}
	res, err := (&Module{}).Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Data["wildcard"] != false {
		t.Errorf("wildcard = %v, want false", res.Data["wildcard"])
	}
	if f := hasTitle(res, "No wildcard DNS response detected"); f == nil || f.Severity != models.SeverityInfo {
		t.Errorf("expected info no-wildcard finding, got %+v", res.Findings)
	}
}

func TestWildcardPrivateCatchAll(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: func(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
		if len(msg.Question) == 0 {
			return testutil.NXDomain(msg), nil
		}
		q := msg.Question[0]
		if strings.HasPrefix(q.Name, "dnsgod-wc-") && q.Qtype == dns.TypeA {
			name := strings.TrimSuffix(q.Name, ".")
			return testutil.Reply(msg, testutil.A(name, "10.0.0.5", 60)), nil
		}
		return testutil.Reply(msg), nil
	}}
	res, err := (&Module{}).Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Data["wildcard"] != true {
		t.Errorf("wildcard = %v, want true", res.Data["wildcard"])
	}
	if f := hasTitle(res, "Wildcard DNS response detected"); f == nil || f.Severity != models.SeverityMedium {
		t.Errorf("expected medium wildcard finding, got %+v", res.Findings)
	} else {
		if f.Occurrences != 3 {
			t.Errorf("wildcard occurrences = %d, want 3", f.Occurrences)
		}
		if len(f.Evidence) != 3 {
			t.Errorf("wildcard evidence entries = %d, want 3 probes listed", len(f.Evidence))
		}
	}
	if f := hasTitle(res, "private or special IP"); f == nil || f.Severity != models.SeverityHigh {
		t.Errorf("expected high private wildcard finding, got %+v", res.Findings)
	}
	ips, _ := res.Data["wildcard_ips"].([]string)
	if len(ips) != 1 || ips[0] != "10.0.0.5" {
		t.Errorf("wildcard_ips = %v", res.Data["wildcard_ips"])
	}
}

func TestWildcardProbesOption(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{})}
	opts := models.Options{Extra: map[string]string{"probes": "2"}}
	res, err := (&Module{}).Run(testCtx(t, mock), models.Target{Domain: "example.com"}, opts)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Data["probes_sent"] != 2 {
		t.Errorf("probes_sent = %v, want 2", res.Data["probes_sent"])
	}
}
