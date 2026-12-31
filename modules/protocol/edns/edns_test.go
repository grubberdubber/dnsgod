package edns

import (
	"context"
	"net"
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

func TestEDNSCookiesVersionAndECS(t *testing.T) {
	handler := func(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
		resp := new(dns.Msg)
		resp.SetReply(msg)
		resp.RecursionAvailable = true
		qopt := msg.IsEdns0()
		opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		opt.SetUDPSize(1232)
		if qopt != nil {
			opt.SetVersion(qopt.Version())
			if qopt.Version() == 1 {
				resp.Rcode = dns.RcodeBadVers
				resp.IsEdns0()
				resp.Extra = append(resp.Extra, opt)
				return resp, nil
			}
			for _, o := range qopt.Option {
				switch o.(type) {
				case *dns.EDNS0_COOKIE:
					opt.Option = append(opt.Option, &dns.EDNS0_COOKIE{
						Code:   dns.EDNS0COOKIE,
						Cookie: "0123456789abcdef0123456789abcdef",
					})
				case *dns.EDNS0_SUBNET:
					opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
						Code:          dns.EDNS0SUBNET,
						Family:        1,
						SourceNetmask: 24,
						SourceScope:   20,
						Address:       net.ParseIP("203.0.113.0").To4(),
					})
				}
			}
		}
		resp.Extra = append(resp.Extra, opt)
		return resp, nil
	}
	mock := &testutil.MockQuerier{Handler: handler}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasTitle(res, "DNS Cookies supported") {
		t.Errorf("expected cookie finding, got %+v", res.Findings)
	}
	if !hasTitle(res, "EDNS Client Subnet honoured by resolver") {
		t.Errorf("expected ECS finding, got %+v", res.Findings)
	}
	if got, _ := res.Data["udp_size"].(uint16); got != 1232 {
		t.Errorf("udp_size = %v, want 1232", res.Data["udp_size"])
	}
	if got, _ := res.Data["edns1_rcode"].(string); got != "BADVERS" {
		t.Errorf("edns1_rcode = %v, want BADVERS", res.Data["edns1_rcode"])
	}
	found := false
	for _, f := range res.Findings {
		if f.Title == "EDNS version 1 rejected with BADVERS" {
			found = true
			if f.Severity != models.SeverityInfo {
				t.Errorf("BADVERS severity = %s, want info", f.Severity)
			}
			if f.EffectiveClassification() != models.ClassificationObservation {
				t.Errorf("BADVERS classification = %s, want observation", f.EffectiveClassification())
			}
			if len(f.Evidence) == 0 || f.Evidence[0].Response != "BADVERS" {
				t.Errorf("BADVERS evidence = %+v, want response BADVERS (not BADSIG)", f.Evidence)
			}
		}
	}
	if !found {
		t.Errorf("BADVERS observation missing: %+v", res.Findings)
	}
	if ok, _ := res.Data["dns_cookie"].(bool); !ok {
		t.Errorf("dns_cookie = %v, want true", res.Data["dns_cookie"])
	}
	if scopeV, _ := res.Data["ecs_scope"].(uint8); scopeV != 20 {
		t.Errorf("ecs_scope = %v, want 20", res.Data["ecs_scope"])
	}
}

func TestEDNSNoEDNSSupport(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: func(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
		resp := new(dns.Msg)
		resp.SetReply(msg)
		return resp, nil
	}}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasTitle(res, "EDNS0 OPT record not returned") {
		t.Errorf("expected missing OPT finding, got %+v", res.Findings)
	}
	if ok, _ := res.Data["dns_cookie"].(bool); ok {
		t.Errorf("dns_cookie should be false when no OPT returned")
	}
}
