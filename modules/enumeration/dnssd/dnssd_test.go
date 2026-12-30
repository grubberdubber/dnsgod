package dnssd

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

func TestDNSSDEnumeration(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"_services._dns-sd._udp.example.com|PTR": {&dns.PTR{Hdr: dns.RR_Header{Name: "_services._dns-sd._udp.example.com.", Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 300}, Ptr: "_http._tcp.example.com."}},
		"_http._tcp.example.com|SRV":             {&dns.SRV{Hdr: dns.RR_Header{Name: "_http._tcp.example.com.", Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 300}, Priority: 10, Weight: 5, Port: 8080, Target: "web.example.com."}},
		"_http._tcp.example.com|TXT":             {&dns.TXT{Hdr: dns.RR_Header{Name: "_http._tcp.example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{"path=/api"}}},
		"web.example.com|A":                      {testutil.A("web.example.com", "203.0.113.10", 300)},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) == 0 || !strings.Contains(res.Findings[0].Title, "_http._tcp.example.com") {
		t.Fatalf("unexpected findings: %+v", res.Findings)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "does not resolve") {
			t.Errorf("resolving target should not be flagged: %+v", f)
		}
	}
}

func TestDNSSDNoServices(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Title != "No DNS-SD services discovered" {
		t.Errorf("unexpected findings: %+v", res.Findings)
	}
}
