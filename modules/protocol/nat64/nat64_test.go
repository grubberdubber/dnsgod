package nat64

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

func testCtx(t *testing.T, m *testutil.MockQuerier) context.Context {
	t.Helper()
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return core.WithDeps(context.Background(), core.Deps{Resolver: m, Guard: g, Log: zerolog.Nop()})
}

func aaaa(name, ip string) *dns.AAAA {
	return &dns.AAAA{Hdr: dns.RR_Header{Name: name + ".", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300}, AAAA: net.ParseIP(ip)}
}

func TestNAT64ResolverDetection(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"ipv4only.arpa|AAAA": {aaaa("ipv4only.arpa", "64:ff9b::c000:aa")},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "DNS64/NAT64 resolver detected") {
		t.Fatalf("unexpected findings: %+v", res.Findings)
	}
	if res.Findings[0].Severity != models.SeverityInfo {
		t.Errorf("resolver detection severity = %s, want info", res.Findings[0].Severity)
	}
	if res.Data["dns64_detected"] != true {
		t.Errorf("dns64_detected = %v", res.Data["dns64_detected"])
	}
}

func TestNAT64TargetSynthesized(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|AAAA": {aaaa("example.com", "64:ff9b::5db8:d822")},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	found := false
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "DNS64 synthesis detected for target") {
			found = true
			if f.Severity != models.SeverityMedium {
				t.Errorf("target synthesis severity = %s, want medium", f.Severity)
			}
		}
	}
	if !found {
		t.Fatalf("expected target synthesis finding, got %+v", res.Findings)
	}
}
