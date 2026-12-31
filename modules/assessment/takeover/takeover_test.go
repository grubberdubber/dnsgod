package takeover

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func runTakeover(t *testing.T, scopeDomains []string, extra map[string]string) (models.Result, error) {
	t.Helper()
	guard, err := scope.New(scopeDomains, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	records := map[string][]dns.RR{
		"www.example.com|CNAME": {testutil.CNAME("www.example.com", "dangling.herokuapp.com", 300)},
		"sub.example.com|CNAME": {testutil.CNAME("sub.example.com", "dangling.unknown-provider.test", 300)},
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(records)}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: mock, Guard: guard, Log: zerolog.Nop()})
	return New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{
		Timeout: time.Second,
		Extra:   extra,
	})
}

func TestTakeoverPotential(t *testing.T) {
	res, err := runTakeover(t, []string{"example.com"}, map[string]string{"subdomains": "www,sub"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var providerFinding *models.Finding
	var genericFinding *models.Finding
	for i := range res.Findings {
		f := &res.Findings[i]
		if strings.Contains(f.Title, "Heroku") {
			providerFinding = f
		}
		if f.Title == "Dangling CNAME target" {
			genericFinding = f
		}
	}
	if providerFinding == nil {
		t.Fatalf("expected Heroku provider takeover finding, got %+v", res.Findings)
	}
	if providerFinding.Severity != models.SeverityHigh {
		t.Errorf("provider finding severity = %s, want high", providerFinding.Severity)
	}
	if providerFinding.Status != "potential" {
		t.Errorf("status = %q, want potential (never auto-verified)", providerFinding.Status)
	}
	if len(providerFinding.Evidence) == 0 {
		t.Error("expected evidence on provider finding")
	}
	if genericFinding == nil {
		t.Error("expected generic dangling CNAME finding")
	} else if genericFinding.Severity != models.SeverityMedium {
		t.Errorf("generic dangling severity = %s, want medium", genericFinding.Severity)
	}
}

func TestTakeoverScopeRejection(t *testing.T) {
	if _, err := runTakeover(t, []string{"other.com"}, map[string]string{"subdomains": "www"}); err == nil {
		t.Fatal("expected scope error")
	}
}

func TestTakeoverNoFindingsWhenResolving(t *testing.T) {
	guard, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	records := map[string][]dns.RR{
		"www.example.com|CNAME": {testutil.CNAME("www.example.com", "live.herokuapp.com", 300)},
		"live.herokuapp.com|A":  {testutil.A("live.herokuapp.com", "203.0.113.10", 300)},
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(records)}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: mock, Guard: guard, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{
		Extra: map[string]string{"subdomains": "www"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("expected no findings for resolving CNAME, got %+v", res.Findings)
	}
}

func TestTakeoverDanglingMX(t *testing.T) {
	guard, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	records := map[string][]dns.RR{
		"example.com|MX": {
			&dns.MX{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 300}, Preference: 10, Mx: "mail.dangling-mx.test."},
		},
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(records)}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: mock, Guard: guard, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	found := false
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "dangling MX") {
			found = true
			if f.Severity != models.SeverityHigh || f.Status != "potential" {
				t.Errorf("dangling MX finding = %s/%s, want high/potential", f.Severity, f.Status)
			}
		}
	}
	if !found {
		t.Errorf("expected dangling MX finding, got %+v", res.Findings)
	}
}

func TestTakeoverNoDanglingMXWhenResolving(t *testing.T) {
	guard, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	records := map[string][]dns.RR{
		"example.com|MX": {
			&dns.MX{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 300}, Preference: 10, Mx: "mail.example.com."},
		},
		"mail.example.com|A": {testutil.A("mail.example.com", "203.0.113.20", 300)},
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(records)}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: mock, Guard: guard, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "dangling MX") {
			t.Errorf("unexpected dangling MX finding: %+v", f)
		}
	}
}
