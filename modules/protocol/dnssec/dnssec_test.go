package dnssec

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

func TestDNSSECInsecureDelegationIsLow(t *testing.T) {
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags:     257,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
		PublicKey: "AAAA",
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|DNSKEY": {key},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	found := false
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "broken DNSSEC chain") || strings.Contains(f.Title, "broken chain") {
			t.Errorf("missing DS must not be reported as a broken chain: %q", f.Title)
		}
		if strings.Contains(f.Title, "Insecure delegation") {
			found = true
			if f.Severity != models.SeverityLow {
				t.Errorf("insecure delegation severity = %s, want low", f.Severity)
			}
			if f.Status != "observed" || f.Confidence != models.ConfidenceHigh {
				t.Errorf("insecure delegation status/confidence = %s/%s", f.Status, f.Confidence)
			}
		}
	}
	if !found {
		t.Errorf("expected insecure delegation finding, got %+v", res.Findings)
	}
}
