package srv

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

func srvRR(name string, target string, port, prio, weight uint16) *dns.SRV {
	return &dns.SRV{
		Hdr:      dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 300},
		Target:   dns.Fqdn(target),
		Port:     port,
		Priority: prio,
		Weight:   weight,
	}
}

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

func TestSRVDiscoveryAndDanglingTarget(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"_sip._tcp.example.com|SRV":  {srvRR("_sip._tcp.example.com", "sip.example.com", 5060, 10, 5)},
		"sip.example.com|A":          {testutil.A("sip.example.com", "203.0.113.10", 300)},
		"_imap._tcp.example.com|SRV": {srvRR("_imap._tcp.example.com", "mail.example.com", 143, 5, 0)},
	})}

	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{
		Extra: map[string]string{"srv_services": "_sip._tcp,_imap._tcp"},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasTitle(res, "SRV service discovered: _sip._tcp") {
		t.Errorf("expected discovery finding for _sip._tcp, got %+v", res.Findings)
	}
	if !hasTitle(res, "SRV service discovered: _imap._tcp") {
		t.Errorf("expected discovery finding for _imap._tcp")
	}
	if !hasTitle(res, "SRV target does not resolve") {
		t.Errorf("expected dangling target finding for mail.example.com")
	}
	found := 0
	for _, f := range res.Findings {
		if f.Title == "SRV target does not resolve" {
			found++
		}
	}
	if found != 1 {
		t.Errorf("expected exactly 1 dangling finding, got %d", found)
	}
	services, _ := res.Data["services_found"].([]string)
	if len(services) != 2 || services[0] != "_imap._tcp" || services[1] != "_sip._tcp" {
		t.Errorf("unexpected services_found: %v", services)
	}
	if tested, _ := res.Data["services_tested"].(int); tested != 2 {
		t.Errorf("services_tested = %v, want 2", res.Data["services_tested"])
	}
}

func TestSRVRequiresScope(t *testing.T) {
	mock := &testutil.MockQuerier{}
	g, _ := scope.New([]string{"other.com"}, nil, false)
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: mock, Guard: g, Log: zerolog.Nop()})
	if _, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{}); err == nil {
		t.Fatal("expected scope error for out-of-scope domain")
	}
}
