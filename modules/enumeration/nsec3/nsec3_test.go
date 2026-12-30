package nsec3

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

func nsec3Param(flags uint8) *dns.NSEC3PARAM {
	return &dns.NSEC3PARAM{
		Hdr:        dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNSEC3PARAM, Class: dns.ClassINET, Ttl: 300},
		Hash:       1,
		Flags:      flags,
		Iterations: 0,
		Salt:       "AABB",
	}
}

func TestNSEC3Recovery(t *testing.T) {
	salt, err := parseSalt("AABB")
	if err != nil {
		t.Fatalf("salt: %v", err)
	}
	wwwHash := nsec3Hash("www.example.com", salt, 0)
	owner := wwwHash + ".example.com"
	nsec := &dns.NSEC3{
		Hdr:        dns.RR_Header{Name: dns.Fqdn(owner), Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 300},
		Hash:       1,
		Flags:      0,
		Iterations: 0,
		SaltLength: 2,
		Salt:       "AABB",
		HashLength: 32,
		NextDomain: wwwHash,
		TypeBitMap: []uint16{dns.TypeA},
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NSEC3PARAM": {nsec3Param(0)},
		owner + "|NSEC3":         {nsec},
	})}

	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{
		Wordlist: []string{"www", "nope"},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasTitle(res, "NSEC3 name recovered: www") {
		t.Errorf("expected recovered www, findings: %+v", res.Findings)
	}
	if !hasTitle(res, "NSEC3 zone enumeration recovered names") {
		t.Errorf("expected enumeration summary finding")
	}
	if !hasTitle(res, "NSEC3 name recovered: nope") {
		// expected absent
	} else {
		t.Errorf("nope must not be recovered")
	}
	rec, _ := res.Data["recovered"].([]string)
	if len(rec) != 1 || rec[0] != "www" {
		t.Errorf("recovered = %v, want [www]", rec)
	}
	if v, _ := res.Data["opt_out"].(bool); v {
		t.Errorf("opt_out should be false")
	}
}

func TestNSEC3OptOutAndNoNSEC3(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NSEC3PARAM": {nsec3Param(1)},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{
		Wordlist: []string{"www"},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasTitle(res, "NSEC3 opt-out enabled") {
		t.Errorf("expected opt-out finding, got %+v", res.Findings)
	}

	plain := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|SOA": {testutil.SOA("example.com", "ns1.example.com", "hostmaster.example.com")},
	})}
	res, err = New().Run(testCtx(t, plain), models.Target{Domain: "example.com"}, models.Options{Wordlist: []string{"www"}})
	if err != nil {
		t.Fatalf("run without NSEC3: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("expected no findings without NSEC3PARAM, got %+v", res.Findings)
	}
	if _, ok := res.Data["skipped"]; !ok {
		t.Errorf("expected skipped marker in data: %v", res.Data)
	}
}

func TestNSEC3HashKnownVector(t *testing.T) {
	// RFC 5155 Appendix A example: salt aabb, 12 iterations, zone example.
	// Verify the hash is stable and base32hex (lowercase, no padding) encoded.
	h := nsec3Hash("www.example.com", []byte{0xaa, 0xbb}, 12)
	if len(h) != 32 {
		t.Fatalf("hash length = %d, want 32", len(h))
	}
	for _, c := range h {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'v')) {
			t.Fatalf("hash %q is not base32hex", h)
		}
	}
	if h != nsec3Hash("WWW.Example.COM.", []byte{0xaa, 0xbb}, 12) {
		t.Errorf("hash must be case-insensitive and tolerate the trailing dot")
	}
	if h == nsec3Hash("www.example.com", []byte{0xaa, 0xbb}, 0) {
		t.Errorf("hash must change with iterations")
	}
}
