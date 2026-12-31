package soa_hygiene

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

func testCtx(t *testing.T, m *testutil.MockQuerier) context.Context {
	t.Helper()
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return core.WithDeps(context.Background(), core.Deps{Resolver: m, Guard: g, Log: zerolog.Nop()})
}

func soaRR(mname, rname string, refresh, retry, expire, minttl uint32) *dns.SOA {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
		Ns:      mname,
		Mbox:    rname,
		Serial:  2026010101,
		Refresh: refresh,
		Retry:   retry,
		Expire:  expire,
		Minttl:  minttl,
	}
}

func hasTitle(res models.Result, substr string) bool {
	for _, f := range res.Findings {
		if strings.Contains(f.Title, substr) {
			return true
		}
	}
	return false
}

func TestSOAHygieneHealthy(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|SOA":   {soaRR("ns1.example.com.", "hostmaster.example.com.", 3600, 600, 604800, 300)},
		"ns1.example.com|A": {testutil.A("ns1.example.com", "203.0.113.1", 300)},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("expected no findings for healthy SOA, got %+v", res.Findings)
	}
	if v, _ := res.Data["mname_resolves"].(bool); !v {
		t.Errorf("mname_resolves = %v", res.Data["mname_resolves"])
	}
}

func TestSOAHygieneBadTimersAndUnresolvedMNAME(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|SOA": {soaRR("dead.example.com.", "hostmaster.example.com.", 100, 200, 150, 172800)},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, want := range []string{
		"SOA retry is not shorter than refresh",
		"SOA expire is shorter than refresh plus retry",
		"SOA negative caching TTL above 24 hours",
		"SOA primary nameserver (MNAME) does not resolve",
	} {
		if !hasTitle(res, want) {
			t.Errorf("missing finding %q; got %+v", want, res.Findings)
		}
	}
}

func TestSOAHygieneZeroAndEmptyAndOutOfScopeMNAME(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|SOA": {soaRR(".", ".", 0, 0, 0, 0)},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, want := range []string{"SOA timer set to zero", "SOA MNAME is empty", "SOA RNAME is empty"} {
		if !hasTitle(res, want) {
			t.Errorf("missing finding %q; got %+v", want, res.Findings)
		}
	}

	out := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|SOA": {soaRR("ns1.other.example.", "hostmaster.example.com.", 3600, 600, 604800, 300)},
	})}
	res, err = New().Run(testCtx(t, out), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run out: %v", err)
	}
	if len(res.Warnings) == 0 || len(res.Findings) != 0 {
		t.Errorf("out-of-scope MNAME: warnings=%v findings=%+v", res.Warnings, res.Findings)
	}

	none := &testutil.MockQuerier{}
	res, err = New().Run(testCtx(t, none), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run none: %v", err)
	}
	if _, ok := res.Data["skipped"]; !ok {
		t.Errorf("expected skipped marker, got %+v", res.Data)
	}
}

func TestSOAHygieneRequiresScope(t *testing.T) {
	g, _ := scope.New([]string{"allowed.example"}, nil, false)
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
	if _, err := New().Run(ctx, models.Target{Domain: "other.example"}, models.Options{}); err == nil {
		t.Fatal("expected scope error")
	}
}
