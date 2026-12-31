package https

import (
	"context"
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

func TestHTTPSRecordsParsed(t *testing.T) {
	rr := &dns.HTTPS{SVCB: dns.SVCB{
		Hdr:      dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
		Priority: 1,
		Target:   "svc.example.com.",
		Value: []dns.SVCBKeyValue{
			&dns.SVCBAlpn{Alpn: []string{"h2", "h3"}},
			&dns.SVCBPort{Port: 8443},
		},
	}}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|HTTPS": {rr},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Title != "HTTPS/SVCB service binding records published" {
		t.Fatalf("unexpected findings: %+v", res.Findings)
	}
	recs, _ := res.Data["records"].([]map[string]any)
	if len(recs) != 1 || recs[0]["mode"] != "service" || recs[0]["target"] != "svc.example.com" {
		t.Errorf("unexpected records: %+v", res.Data["records"])
	}
}

func TestHTTPSNoRecordsIsInfo(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Severity != models.SeverityInfo {
		t.Errorf("expected info finding, got %+v", res.Findings)
	}
}

func TestHTTPSAliasModeResolutionAndDangling(t *testing.T) {
	httpsAlias := &dns.HTTPS{SVCB: dns.SVCB{
		Hdr:      dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
		Priority: 0,
		Target:   "missing.example.com.",
	}}
	svcbAlias := &dns.SVCB{
		Hdr:      dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 300},
		Priority: 0,
		Target:   "alt.example.com.",
	}
	svcbService := &dns.SVCB{
		Hdr:      dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 300},
		Priority: 1,
		Target:   "svc.example.com.",
		Value:    []dns.SVCBKeyValue{&dns.SVCBAlpn{Alpn: []string{"h2"}}},
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|HTTPS": {httpsAlias},
		"example.com|SVCB":  {svcbAlias, svcbService},
		"alt.example.com|A": {testutil.A("alt.example.com", "203.0.113.5", 300)},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	recs, _ := res.Data["records"].([]map[string]any)
	if len(recs) != 3 {
		t.Fatalf("records = %+v, want 3", recs)
	}
	foundDangling := false
	for _, f := range res.Findings {
		if f.Title == "HTTPS AliasMode target does not resolve" && f.Severity == models.SeverityLow && f.AffectedAsset == "missing.example.com" {
			foundDangling = true
		}
	}
	if !foundDangling {
		t.Errorf("expected dangling alias Low finding, got %+v", res.Findings)
	}
	if len(res.Findings) != 2 {
		t.Errorf("findings = %+v, want summary + dangling alias only", res.Findings)
	}
}

func TestHTTPSAliasTargetOutsideScopeSkipped(t *testing.T) {
	rr := &dns.HTTPS{SVCB: dns.SVCB{
		Hdr:      dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
		Priority: 0,
		Target:   "evil.other.",
	}}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|HTTPS": {rr},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, f := range res.Findings {
		if f.Title == "HTTPS AliasMode target does not resolve" {
			t.Errorf("must not query/probe alias outside scope: %+v", f)
		}
	}
}
