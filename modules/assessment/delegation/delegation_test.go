package delegation

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

type fakeResolver struct {
	*testutil.MockQuerier
	exchange func(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error)
}

func (f *fakeResolver) ExchangeTo(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error) {
	return f.exchange(ctx, server, msg, network)
}

func makeCtx(t *testing.T, mock *testutil.MockQuerier, exch func(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error)) context.Context {
	t.Helper()
	g, err := scope.New([]string{"example.com"}, []string{"203.0.113.0/24", "198.51.100.0/24"}, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	var q resolver.Querier = mock
	if exch != nil {
		q = &fakeResolver{MockQuerier: mock, exchange: exch}
	}
	return core.WithDeps(context.Background(), core.Deps{Resolver: q, Guard: g, Log: zerolog.Nop()})
}

func hasTitle(rs models.Result, sub string) bool {
	for _, f := range rs.Findings {
		if strings.Contains(f.Title, sub) {
			return true
		}
	}
	return false
}

func TestDelegationHealthyAndSerialMismatch(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NS":    {testutil.NS("example.com", "ns1.example.com", 300), testutil.NS("example.com", "ns2.example.com", 300)},
		"ns1.example.com|A": {testutil.A("ns1.example.com", "203.0.113.53", 300)},
		"ns2.example.com|A": {testutil.A("ns2.example.com", "198.51.100.54", 300)},
		"example.com|SOA":   {testutil.SOA("example.com", "ns1.example.com", "hostmaster.example.com")},
	})}
	exch := func(_ context.Context, server string, msg *dns.Msg, _ string) (*dns.Msg, error) {
		reply := new(dns.Msg)
		reply.SetReply(msg)
		reply.Authoritative = true
		serial := uint32(10)
		if strings.HasPrefix(server, "198.51.100.54") {
			serial = 11
		}
		soa := testutil.SOA("example.com", "ns1.example.com", "hostmaster.example.com")
		soa.Serial = serial
		reply.Answer = append(reply.Answer, soa)
		return reply, nil
	}
	ctx := makeCtx(t, mock, exch)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasTitle(res, "out of sync") {
		t.Errorf("expected serial mismatch finding, got %+v", res.Findings)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "Lame delegation") {
			t.Errorf("unexpected lame finding: %s", f.Title)
		}
		if strings.Contains(f.Title, "/24") {
			t.Errorf("unexpected /24 finding (subnets differ): %s", f.Title)
		}
	}
	if res.Data["exchanges_done"] != true {
		t.Errorf("exchanges_done = %v", res.Data["exchanges_done"])
	}
}

func TestDelegationSingleNSLameAndMissingGlue(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NS":    {testutil.NS("example.com", "ns1.example.com", 300)},
		"ns1.example.com|A": {testutil.A("ns1.example.com", "203.0.113.53", 300)},
		"example.com|SOA":   {testutil.SOA("example.com", "ns1.example.com", "hostmaster.example.com")},
	})}
	exch := func(_ context.Context, _ string, msg *dns.Msg, _ string) (*dns.Msg, error) {
		reply := new(dns.Msg)
		reply.SetReply(msg)
		reply.Authoritative = false
		return reply, nil
	}
	ctx := makeCtx(t, mock, exch)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasTitle(res, "Single nameserver") {
		t.Errorf("expected single NS finding, got %+v", res.Findings)
	}
	if !hasTitle(res, "Lame delegation") {
		t.Errorf("expected lame delegation finding, got %+v", res.Findings)
	}

	// Missing glue: in-bailiwick NS without address.
	mock2 := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NS":  {testutil.NS("example.com", "ns1.example.com", 300)},
		"example.com|SOA": {testutil.SOA("example.com", "ns1.example.com", "hostmaster.example.com")},
	})}
	ctx2 := makeCtx(t, mock2, nil)
	res2, err := (&Module{}).Run(ctx2, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run glue: %v", err)
	}
	if !hasTitle(res2, "Missing glue") {
		t.Errorf("expected missing glue finding, got %+v", res2.Findings)
	}
}

func TestDelegationNoNS(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{})}
	ctx := makeCtx(t, mock, nil)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) == 0 || !strings.Contains(res.Findings[0].Title, "No NS records") {
		t.Errorf("expected no NS finding, got %+v", res.Findings)
	}
}

func TestDelegationProbeError(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NS":    {testutil.NS("example.com", "ns1.example.com", 300), testutil.NS("example.com", "ns2.example.com", 300)},
		"ns1.example.com|A": {testutil.A("ns1.example.com", "203.0.113.53", 300)},
		"ns2.example.com|A": {testutil.A("ns2.example.com", "198.51.100.54", 300)},
		"example.com|SOA":   {testutil.SOA("example.com", "ns1.example.com", "hostmaster.example.com")},
	})}
	var seen []string
	exch := func(_ context.Context, server string, _ *dns.Msg, _ string) (*dns.Msg, error) {
		seen = append(seen, server)
		return nil, errors.New("timeout")
	}
	ctx := makeCtx(t, mock, exch)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(seen) == 0 {
		t.Fatal("expected probes on nameserver IPs in scope")
	}
	if !hasTitle(res, "inconclusive") {
		t.Errorf("expected inconclusive probe finding, got %+v", res.Findings)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "inconclusive") {
			if f.Severity != models.SeverityLow || f.Status != "inconclusive" || f.Confidence != models.ConfidenceLow {
				t.Errorf("inconclusive probe finding = sev %s status %s conf %s", f.Severity, f.Status, f.Confidence)
			}
			if strings.Contains(strings.ToLower(f.Title), "lame delegation") {
				t.Errorf("timeout must not be reported as lame delegation: %q", f.Title)
			}
		}
	}
}
