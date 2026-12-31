package spf_chain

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

func hasTitle(res models.Result, substr string) bool {
	for _, f := range res.Findings {
		if strings.Contains(f.Title, substr) {
			return true
		}
	}
	return false
}

func TestSPFChainCountsRecursiveLookupsAndMissing(t *testing.T) {
	// 8 lookups in the included record + 1 include + 2 top-level a/mx = 11.
	inner := "v=spf1 a mx a:a.example.com mx:m.example.com ptr exists:x.example.com include:_spf2.example.com ip4:203.0.113.0/24 -all"
	inner2 := "v=spf1 a mx a:a.example.com mx:m.example.com ip4:203.0.113.0/24 -all" // 4 more
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|TXT":       {testutil.TXT("example.com", 300, "v=spf1 a mx include:_spf.example.com -all")},
		"_spf.example.com|TXT":  {testutil.TXT("_spf.example.com", 300, inner)},
		"_spf2.example.com|TXT": {testutil.TXT("_spf2.example.com", 300, inner2)},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	// root: a + mx + include = 3; inner: a, mx, a:, mx:, ptr, exists:, include: = 7; inner2: 4. total = 14.
	if got, _ := res.Data["lookup_count"].(int); got != 14 {
		t.Errorf("lookup_count = %v, want 14", res.Data["lookup_count"])
	}
	if !hasTitle(res, "SPF DNS lookup limit exceeded") {
		t.Errorf("expected recursive lookup limit finding, got %+v", res.Findings)
	}
	if hasTitle(res, "has no SPF record") {
		t.Errorf("unexpected missing finding: %+v", res.Findings)
	}
}

func TestSPFChainLoopAndMissingAndScope(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|TXT":         {testutil.TXT("example.com", 300, "v=spf1 include:a.example.com -all")},
		"a.example.com|TXT":       {testutil.TXT("a.example.com", 300, "v=spf1 include:b.example.com -all")},
		"b.example.com|TXT":       {testutil.TXT("b.example.com", 300, "v=spf1 include:a.example.com redirect=missing.example.com -all")},
		"missing.example.com|TXT": {testutil.TXT("missing.example.com", 300, "v=spf1 a -all")},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasTitle(res, "loop detected") {
		t.Errorf("expected loop finding, got %+v", res.Findings)
	}
	// redirect target has SPF, include target b/a loops; no missing expected here.
	if hasTitle(res, "has no SPF record") {
		t.Errorf("redirect target has SPF, unexpected missing finding: %+v", res.Findings)
	}

	missingMock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|TXT":      {testutil.TXT("example.com", 300, "v=spf1 include:none.example.com include:ext.other -all")},
		"none.example.com|TXT": {testutil.TXT("none.example.com", 300, "v=spf1 ip4:203.0.113.1 -all")},
	})}
	// none.example.com has an SPF record; use a target with TXT but no v=spf1 instead.
	missingMock = &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|TXT":      {testutil.TXT("example.com", 300, "v=spf1 include:none.example.com include:ext.other -all")},
		"none.example.com|TXT": {testutil.TXT("none.example.com", 300, "v=google-site-verification=abc")},
	})}
	res, err = New().Run(testCtx(t, missingMock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run missing: %v", err)
	}
	if !hasTitle(res, "target has no SPF record") {
		t.Errorf("expected missing include target finding, got %+v", res.Findings)
	}
	out, _ := res.Data["outside_scope"].([]string)
	if len(out) != 1 || out[0] != "ext.other" {
		t.Errorf("outside_scope = %v, want [ext.other]", out)
	}
}

func TestSPFChainMultiRecordAndNoSPF(t *testing.T) {
	multi := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|TXT": {
			testutil.TXT("example.com", 300, "v=spf1 -all"),
			testutil.TXT("example.com", 300, "v=spf1 ip4:203.0.113.1 -all"),
		},
	})}
	res, err := New().Run(testCtx(t, multi), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run multi: %v", err)
	}
	if !hasTitle(res, "Multiple SPF records") {
		t.Errorf("expected multiple SPF finding, got %+v", res.Findings)
	}
	none := &testutil.MockQuerier{}
	res, err = New().Run(testCtx(t, none), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run none: %v", err)
	}
	if _, ok := res.Data["skipped"]; !ok {
		t.Errorf("expected skipped data, got %+v", res.Data)
	}
}

func TestSPFChainRequiresScope(t *testing.T) {
	g, _ := scope.New([]string{"allowed.example"}, nil, false)
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
	if _, err := New().Run(ctx, models.Target{Domain: "other.example"}, models.Options{}); err == nil {
		t.Fatal("expected scope error")
	}
}
