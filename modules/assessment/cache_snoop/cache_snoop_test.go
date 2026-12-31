package cache_snoop

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

type fakeExchanger struct {
	*testutil.MockQuerier
	seen []*dns.Msg
}

func (f *fakeExchanger) ExchangeTo(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error) {
	f.seen = append(f.seen, msg.Copy())
	if msg.RecursionDesired {
		return testutil.NXDomain(msg), nil
	}
	q := msg.Question[0]
	if q.Name == "www.example.com." && q.Qtype == dns.TypeA {
		return testutil.Reply(msg, testutil.A("www.example.com", "203.0.113.10", 60)), nil
	}
	return testutil.NXDomain(msg), nil
}

func TestCacheSnoopFindsCachedAnswer(t *testing.T) {
	fe := &fakeExchanger{MockQuerier: &testutil.MockQuerier{}}
	g, err := scope.New([]string{"example.com"}, []string{"127.0.0.1/32"}, true)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: fe, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{
		Extra: map[string]string{"resolver": "127.0.0.1:5353", "snoop_names": "www,api,evil.other"},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	found := false
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "cache snooping") && f.Severity == models.SeverityMedium {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected medium cache snooping finding, got %+v", res.Findings)
	}
	for _, m := range fe.seen {
		if m.RecursionDesired {
			t.Errorf("cache snoop query for %s must set RD=0", m.Question[0].Name)
		}
	}
	skipped, _ := res.Data["skipped_names"].([]string)
	if len(skipped) != 1 || skipped[0] != "evil.other" {
		t.Errorf("skipped_names = %v, want [evil.other]", skipped)
	}
	results, _ := res.Data["results"].([]map[string]any)
	if len(results) != 1 {
		t.Fatalf("results = %+v", results)
	}
	cached, _ := results[0]["cached"].([]map[string]any)
	if len(cached) != 1 || cached[0]["name"] != "www.example.com" {
		t.Errorf("cached = %+v", cached)
	}
}

func TestCacheSnoopRequiresScope(t *testing.T) {
	fe := &fakeExchanger{MockQuerier: &testutil.MockQuerier{}}
	g, _ := scope.New([]string{"allowed.example"}, nil, false)
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: fe, Guard: g, Log: zerolog.Nop()})
	if _, err := New().Run(ctx, models.Target{Domain: "other.example"}, models.Options{
		Extra: map[string]string{"resolver": "8.8.8.8:53"},
	}); err == nil {
		t.Fatal("expected scope error")
	}
}

type udpExchanger struct {
	*testutil.MockQuerier
	client *dns.Client
	seen   []*dns.Msg
}

func (u *udpExchanger) ExchangeTo(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error) {
	u.seen = append(u.seen, msg.Copy())
	c := u.client
	if c == nil {
		c = &dns.Client{Timeout: time.Second}
	}
	resp, _, err := c.ExchangeContext(ctx, msg, server)
	return resp, err
}

func TestCacheSnoopRealUDPServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var rdZeroSeen atomic.Bool
	srv := &dns.Server{
		PacketConn: pc,
		Net:        "udp",
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			if len(r.Question) == 0 {
				return
			}
			q := r.Question[0]
			if !r.RecursionDesired && q.Name == "www.example.com." && q.Qtype == dns.TypeA {
				rdZeroSeen.Store(true)
				_ = w.WriteMsg(testutil.Reply(r, testutil.A("www.example.com", "203.0.113.10", 60)))
				return
			}
			_ = w.WriteMsg(testutil.NXDomain(r))
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()

	addr := pc.LocalAddr().String()
	ex := &udpExchanger{MockQuerier: &testutil.MockQuerier{}, client: &dns.Client{Timeout: time.Second}}
	g, err := scope.New([]string{"example.com"}, []string{"127.0.0.1/32"}, true)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: ex, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{
		Extra: map[string]string{"resolver": addr, "snoop_names": "www|api"},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !rdZeroSeen.Load() {
		t.Error("DNS server did not receive any RD=0 query")
	}
	found := false
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "cache snooping") && f.Severity == models.SeverityMedium && f.Status == "verified" {
			found = true
			if !strings.Contains(f.Description, "203.0.113.10") && len(f.Evidence) == 0 {
				t.Errorf("missing evidence: %+v", f)
			}
		}
	}
	if !found {
		t.Fatalf("expected verified Medium finding, got %+v", res.Findings)
	}
	for _, m := range ex.seen {
		if m.RecursionDesired {
			t.Errorf("query %s set RD=1, want RD=0", m.Question[0].Name)
		}
	}
}
