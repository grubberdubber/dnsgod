package hygiene

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

type serverMock struct {
	*testutil.MockQuerier
	byServer map[string]func(*dns.Msg) *dns.Msg
}

func (s *serverMock) ExchangeTo(_ context.Context, server string, msg *dns.Msg, _ string) (*dns.Msg, error) {
	h, ok := s.byServer[server]
	if !ok {
		return nil, fmt.Errorf("no handler for server %s", server)
	}
	return h(msg), nil
}

func testCtx(t *testing.T, q *serverMock) context.Context {
	t.Helper()
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return core.WithDeps(context.Background(), core.Deps{Resolver: q, Guard: g, Log: zerolog.Nop()})
}

func hasTitle(rs models.Result, title string) bool {
	for _, f := range rs.Findings {
		if f.Title == title {
			return true
		}
	}
	return false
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

func reply(msg *dns.Msg, rcode int, ra, aa bool, rrs ...dns.RR) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(msg)
	resp.Rcode = rcode
	resp.RecursionAvailable = ra
	resp.Authoritative = aa
	resp.Answer = append(resp.Answer, rrs...)
	return resp
}

func isVersionQuery(msg *dns.Msg) bool {
	return len(msg.Question) > 0 && strings.EqualFold(msg.Question[0].Name, "version.bind.")
}

func TestHygieneDetectsProblems(t *testing.T) {
	base := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NS": {
			testutil.NS("example.com", "ns1.example.com", 300),
			testutil.NS("example.com", "ns2.example.com", 300),
			testutil.NS("example.com", "ns3.example.com", 300),
		},
		"ns1.example.com|A": {testutil.A("ns1.example.com", "198.51.100.53", 300)},
		"ns2.example.com|A": {testutil.A("ns2.example.com", "203.0.113.53", 300)},
		"ns3.example.com|A": {testutil.A("ns3.example.com", "192.0.2.53", 300)},
	})}

	mock := &serverMock{
		MockQuerier: base,
		byServer: map[string]func(*dns.Msg) *dns.Msg{
			"198.51.100.53": func(msg *dns.Msg) *dns.Msg {
				q := msg.Question[0]
				switch {
				case isVersionQuery(msg):
					return reply(msg, dns.RcodeNameError, false, true)
				case q.Qtype == dns.TypeDNSKEY:
					return reply(msg, dns.RcodeSuccess, false, true, dnskeyRR())
				case strings.EqualFold(q.Name, "example.com."):
					return reply(msg, dns.RcodeSuccess, false, true, testutil.A("example.com", "198.51.100.10", 60))
				default:
					return reply(msg, dns.RcodeNameError, false, true)
				}
			},
			"203.0.113.53": func(msg *dns.Msg) *dns.Msg {
				q := msg.Question[0]
				switch {
				case isVersionQuery(msg):
					return reply(msg, dns.RcodeSuccess, true, false, testutil.TXT("version.bind", 0, "9.18.1 open-recursive"))
				case q.Qtype == dns.TypeDNSKEY:
					return reply(msg, dns.RcodeSuccess, true, false, dnskeyRR())
				case strings.EqualFold(q.Name, "example.com."):
					return reply(msg, dns.RcodeSuccess, true, false, testutil.A("example.com", "203.0.113.10", 60))
				default:
					return reply(msg, dns.RcodeNameError, true, false)
				}
			},
			"192.0.2.53": func(msg *dns.Msg) *dns.Msg {
				q := msg.Question[0]
				switch {
				case isVersionQuery(msg):
					return reply(msg, dns.RcodeNameError, false, true)
				case q.Qtype == dns.TypeDNSKEY:
					return reply(msg, dns.RcodeSuccess, false, true, dnskeyRR())
				case strings.EqualFold(q.Name, "example.com."):
					return reply(msg, dns.RcodeSuccess, false, true, testutil.A("example.com", "198.51.100.10", 60))
				default:
					// Wildcard answer for any nonexistent name.
					return reply(msg, dns.RcodeSuccess, false, true, testutil.A(q.Name, "198.51.100.99", 60))
				}
			},
		},
	}

	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{Concurrency: 2})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	want := []string{
		"Open resolver: recursion available on ns2.example.com",
		"Server discloses version via CHAOS TXT",
		"Wildcard or NXDOMAIN-hijack response for nonexistent names",
		"Inconsistent A answers across nameservers",
	}
	for _, w := range want {
		if !hasTitle(res, w) {
			t.Errorf("missing finding %q; got %+v", w, titles(res))
		}
	}
	if hasTitle(res, "Zone appears unsigned (no DNSKEY)") {
		t.Errorf("zone has DNSKEY on all servers; unsigned finding must not appear")
	}
	for _, f := range res.Findings {
		if strings.HasPrefix(f.Title, "Open resolver") && f.Status != "potential" {
			t.Errorf("open resolver finding must be marked potential, got %q", f.Status)
		}
	}
	if any, _ := res.Data["any_dnssec"].(bool); !any {
		t.Errorf("any_dnssec = %v, want true", res.Data["any_dnssec"])
	}
}

func TestHygieneNoServers(t *testing.T) {
	mock := &serverMock{MockQuerier: &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{})}}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasTitle(res, "No probeable nameservers found") {
		t.Errorf("expected no-servers finding, got %+v", titles(res))
	}
}

func titles(rs models.Result) []string {
	out := make([]string, 0, len(rs.Findings))
	for _, f := range rs.Findings {
		out = append(out, f.Title)
	}
	return out
}
