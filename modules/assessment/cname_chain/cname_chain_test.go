package cname_chain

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

func cname(name, target string) *dns.CNAME {
	return &dns.CNAME{Hdr: dns.RR_Header{Name: name + ".", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: target + "."}
}

func TestCNAMEChainResolved(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"www.example.com|CNAME": {cname("www.example.com", "mid.example.com")},
		"mid.example.com|CNAME": {cname("mid.example.com", "final.example.com")},
		"final.example.com|A":   {testutil.A("final.example.com", "203.0.113.7", 300)},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "www.example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Title != "CNAME chain resolved" {
		t.Fatalf("unexpected findings: %+v", res.Findings)
	}
	chain, _ := res.Data["chain"].([]string)
	if len(chain) != 3 || chain[2] != "final.example.com" {
		t.Errorf("chain = %+v", res.Data["chain"])
	}
}

func TestCNAMEChainLoop(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"a.example.com|CNAME": {cname("a.example.com", "b.example.com")},
		"b.example.com|CNAME": {cname("b.example.com", "a.example.com")},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "a.example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "loop") || res.Findings[0].Severity != models.SeverityMedium {
		t.Fatalf("unexpected findings: %+v", res.Findings)
	}
}

func TestCNAMEChainDangling(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"dangling.example.com|CNAME": {cname("dangling.example.com", "gone.example.com")},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "dangling.example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "dangling") {
		t.Fatalf("unexpected findings: %+v", res.Findings)
	}
	f := res.Findings[0]
	if f.Severity != models.SeverityLow || f.Status != "potential" || f.AffectedAsset != "gone.example.com" || f.Remediation == "" {
		t.Errorf("unexpected dangling finding: %+v", f)
	}
}
