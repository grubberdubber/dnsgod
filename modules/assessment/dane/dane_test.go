package dane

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

func hasTitle(rs models.Result, title string) bool {
	for _, f := range rs.Findings {
		if f.Title == title {
			return true
		}
	}
	return false
}

func tlsaRR(name string, usage, selector, matching uint8, cert string) *dns.TLSA {
	return &dns.TLSA{
		Hdr:          dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeTLSA, Class: dns.ClassINET, Ttl: 300},
		Usage:        usage,
		Selector:     selector,
		MatchingType: matching,
		Certificate:  cert,
	}
}

func dnskeyRR() *dns.DNSKEY {
	return &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags:     257,
		Protocol:  3,
		Algorithm: 13,
		PublicKey: "AAAA",
	}
}

func TestDANETLSAWithDNSSEC(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"_443._tcp.example.com|TLSA": {tlsaRR("_443._tcp.example.com", 3, 1, 1, "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899")},
		"example.com|DNSKEY":         {dnskeyRR()},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasTitle(res, "TLSA record published") {
		t.Errorf("expected TLSA published finding, got %+v", res.Findings)
	}
	if hasTitle(res, "TLSA records published without DNSSEC") {
		t.Errorf("unexpected no-DNSSEC finding when DNSKEY exists")
	}
	if signed, _ := res.Data["dnskey"].(bool); !signed {
		t.Errorf("dnskey = %v, want true", res.Data["dnskey"])
	}
	if n, _ := res.Data["record_count"].(int); n != 1 {
		t.Errorf("record_count = %v, want 1", res.Data["record_count"])
	}
}

func TestDANEMissingDNSSECAndInvalidFields(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"_443._tcp.example.com|TLSA": {tlsaRR("_443._tcp.example.com", 9, 7, 5, "AABB")},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{
		Extra: map[string]string{"dane_ports": "443,8443"},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, w := range []string{
		"TLSA records published without DNSSEC",
		"TLSA record has unknown certificate usage",
		"TLSA record has unknown selector",
		"TLSA record has unknown matching type",
	} {
		if !hasTitle(res, w) {
			t.Errorf("missing finding %q, got %+v", w, res.Findings)
		}
	}
	names, _ := res.Data["names_tested"].([]string)
	if len(names) != 2 || names[1] != "_8443._tcp.example.com" {
		t.Errorf("names_tested = %v", names)
	}
}

func TestDANENoTLSA(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasTitle(res, "No TLSA records published (DANE not configured)") {
		t.Errorf("expected no-TLSA finding, got %+v", res.Findings)
	}
}
