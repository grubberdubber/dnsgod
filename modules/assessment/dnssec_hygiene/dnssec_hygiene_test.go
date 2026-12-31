package dnssec_hygiene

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

func TestDNSSECHygieneFlagsProblems(t *testing.T) {
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags:     256, // zone key without SEP
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
		PublicKey: "AAAA",
	}
	ds := &dns.DS{
		Hdr:        dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 300},
		KeyTag:     1234,
		Algorithm:  dns.ECDSAP256SHA256,
		DigestType: dns.SHA1,
		Digest:     "ABCD",
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|DNSKEY": {key},
		"example.com|DS":     {ds},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	want := map[string]bool{"SEP": false, "SHA-1": false}
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "SEP") {
			want["SEP"] = true
			if f.Severity != models.SeverityMedium {
				t.Errorf("SEP severity = %s, want medium", f.Severity)
			}
		}
		if strings.Contains(f.Title, "SHA-1") {
			want["SHA-1"] = true
			if f.Severity != models.SeverityLow {
				t.Errorf("SHA-1 DS severity = %s, want low", f.Severity)
			}
		}
	}
	for k, ok := range want {
		if !ok {
			t.Errorf("missing finding for %s: %+v", k, res.Findings)
		}
	}
}

func TestDNSSECHygieneHealthyAndSkipped(t *testing.T) {
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags:     257,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
		PublicKey: "AAAA",
	}
	ds := &dns.DS{
		Hdr:        dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 300},
		KeyTag:     1234,
		Algorithm:  dns.ECDSAP256SHA256,
		DigestType: dns.SHA256,
		Digest:     "ABCD",
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|DNSKEY": {key},
		"example.com|DS":     {ds},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("expected no findings for healthy keys, got %+v", res.Findings)
	}
	if res.Data["has_sep"] != true || res.Data["has_zone_key"] != true {
		t.Errorf("data = %+v", res.Data)
	}
	empty := &testutil.MockQuerier{}
	res, err = New().Run(testCtx(t, empty), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run empty: %v", err)
	}
	if _, ok := res.Data["skipped"]; !ok {
		t.Errorf("expected skipped marker, got %+v", res.Data)
	}
}
