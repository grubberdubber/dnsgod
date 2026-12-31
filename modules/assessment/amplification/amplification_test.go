package amplification

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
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
	servers  []string
}

func (f *fakeResolver) ExchangeTo(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error) {
	if f.exchange == nil {
		return nil, errors.New("unexpected direct server exchange")
	}
	return f.exchange(ctx, server, msg, network)
}

func (f *fakeResolver) Servers() []string { return f.servers }

func makeCtxWith(t *testing.T, mock *testutil.MockQuerier, exch func(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error), domains, cidrs []string, allowPrivate bool, servers []string) context.Context {
	t.Helper()
	g, err := scope.New(domains, cidrs, allowPrivate)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	var q resolver.Querier = mock
	if exch != nil || len(servers) > 0 {
		q = &fakeResolver{MockQuerier: mock, exchange: exch, servers: servers}
	}
	return core.WithDeps(context.Background(), core.Deps{Resolver: q, Guard: g, Log: zerolog.Nop()})
}

func makeCtx(t *testing.T, mock *testutil.MockQuerier, exch func(ctx context.Context, server string, msg *dns.Msg, network string) (*dns.Msg, error)) context.Context {
	t.Helper()
	return makeCtxWith(t, mock, exch, []string{"example.com"}, []string{"203.0.113.0/24"}, false, nil)
}

func hasTitle(rs models.Result, sub string) *models.Finding {
	for i := range rs.Findings {
		if strings.Contains(rs.Findings[i].Title, sub) {
			return &rs.Findings[i]
		}
	}
	return nil
}

func TestAmplificationHighTXTAndANY(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NS":    {testutil.NS("example.com", "ns1.example.com", 300)},
		"ns1.example.com|A": {testutil.A("ns1.example.com", "203.0.113.53", 300)},
	})}
	exch := func(_ context.Context, _ string, msg *dns.Msg, _ string) (*dns.Msg, error) {
		resp := new(dns.Msg)
		resp.SetReply(msg)
		resp.Authoritative = true
		switch msg.Question[0].Qtype {
		case dns.TypeANY:
			for i := 0; i < 20; i++ {
				resp.Answer = append(resp.Answer, testutil.A("example.com", fmt.Sprintf("198.51.100.%d", i+1), 300))
			}
		case dns.TypeTXT:
			resp.Answer = append(resp.Answer,
				testutil.TXT("example.com", 300, strings.Repeat("a", 200)),
				testutil.TXT("example.com", 300, strings.Repeat("b", 200)))
		default:
			resp.Answer = append(resp.Answer, testutil.A("example.com", "198.51.100.10", 300))
		}
		return resp, nil
	}
	ctx := makeCtx(t, mock, exch)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	anyF := hasTitle(res, "ANY query returns resource records")
	if anyF == nil || anyF.Severity != models.SeverityLow {
		t.Errorf("expected low ANY amplification potential finding, got %+v", res.Findings)
	}
	if anyF != nil {
		if anyF.Target != "example.com" || anyF.AffectedAsset != "203.0.113.53" || anyF.AssetType != "nameserver" {
			t.Errorf("ANY target/asset = %q / %q / %q", anyF.Target, anyF.AffectedAsset, anyF.AssetType)
		}
	}
	txtF := hasTitle(res, "High TXT response amplification potential")
	if txtF == nil || txtF.Severity != models.SeverityMedium {
		t.Errorf("expected medium TXT amplification potential finding, got %+v", res.Findings)
	}
	if txtF != nil && txtF.Status != "potential" {
		t.Errorf("TXT amplification status = %q, want potential", txtF.Status)
	}
	results, _ := res.Data["results"].([]map[string]any)
	if len(results) != 1 {
		t.Fatalf("results = %v", res.Data["results"])
	}
	if results[0]["error"] != nil {
		t.Errorf("probe error: %v", results[0]["error"])
	}
}

func TestAmplificationMinimizedANYAndSmallResponses(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NS":    {testutil.NS("example.com", "ns1.example.com", 300)},
		"ns1.example.com|A": {testutil.A("ns1.example.com", "203.0.113.53", 300)},
	})}
	exch := func(_ context.Context, _ string, msg *dns.Msg, _ string) (*dns.Msg, error) {
		resp := new(dns.Msg)
		resp.SetReply(msg)
		resp.Authoritative = true
		if msg.Question[0].Qtype == dns.TypeANY {
			resp.Answer = append(resp.Answer, &dns.HINFO{
				Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeHINFO, Class: dns.ClassINET, Ttl: 300},
				Cpu: "RFC8482", Os: "",
			})
		}
		return resp, nil
	}
	ctx := makeCtx(t, mock, exch)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("expected no amplification findings for minimized ANY and empty TXT, got %+v", res.Findings)
	}
}

func TestAmplificationNoExchangeOrOutOfScope(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NS":    {testutil.NS("example.com", "ns1.example.com", 300)},
		"ns1.example.com|A": {testutil.A("ns1.example.com", "203.0.113.53", 300)},
	})}
	// No ExchangeTo on MockQuerier: module skips cleanly.
	ctx := makeCtx(t, mock, nil)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Data["skipped"] == nil && res.Data["exchanges_done"] != nil {
		t.Errorf("expected skip or clean result, data=%v", res.Data)
	}
}

func TestAmplificationIgnoresTruncatedNonAuthoritativeAndRefused(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NS":    {testutil.NS("example.com", "ns1.example.com", 300)},
		"ns1.example.com|A": {testutil.A("ns1.example.com", "203.0.113.53", 300)},
	})}
	bigReply := func(msg *dns.Msg) *dns.Msg {
		resp := new(dns.Msg)
		resp.SetReply(msg)
		switch msg.Question[0].Qtype {
		case dns.TypeANY:
			for i := 0; i < 10; i++ {
				resp.Answer = append(resp.Answer, testutil.A("example.com", fmt.Sprintf("198.51.100.%d", i+1), 300))
			}
		case dns.TypeTXT:
			resp.Answer = append(resp.Answer,
				testutil.TXT("example.com", 300, strings.Repeat("x", 200)),
				testutil.TXT("example.com", 300, strings.Repeat("y", 200)))
		}
		return resp
	}
	cases := []struct {
		name      string
		mutate    func(*dns.Msg)
		entryFlag string
	}{
		{
			name:      "non-authoritative",
			mutate:    func(m *dns.Msg) { m.Authoritative = false },
			entryFlag: "any_authoritative",
		},
		{
			name:      "truncated",
			mutate:    func(m *dns.Msg) { m.Authoritative = true; m.Truncated = true },
			entryFlag: "any_truncated",
		},
		{
			name:      "refused",
			mutate:    func(m *dns.Msg) { m.Authoritative = true; m.Rcode = dns.RcodeRefused },
			entryFlag: "any_rcode",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exch := func(_ context.Context, _ string, msg *dns.Msg, _ string) (*dns.Msg, error) {
				resp := bigReply(msg)
				tc.mutate(resp)
				return resp, nil
			}
			ctx := makeCtx(t, mock, exch)
			res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			if len(res.Findings) != 0 {
				t.Errorf("%s response must not produce amplification findings: %+v", tc.name, res.Findings)
			}
			if len(res.Warnings) == 0 {
				t.Errorf("%s response should produce execution warnings", tc.name)
			}
			results, _ := res.Data["results"].([]map[string]any)
			if len(results) != 1 {
				t.Fatalf("results = %v", res.Data["results"])
			}
			if results[0]["any_inconclusive"] != true {
				t.Errorf("expected any_inconclusive=true, got %v", results[0])
			}
			if results[0][tc.entryFlag] == nil {
				t.Errorf("expected %s recorded, got %v", tc.entryFlag, results[0])
			}
			if tc.name == "non-authoritative" && results[0]["any_authoritative"] != false {
				t.Errorf("any_authoritative = %v, want false", results[0]["any_authoritative"])
			}
		})
	}
}

func TestAmplificationANYErrorStillProbesTXT(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NS":    {testutil.NS("example.com", "ns1.example.com", 300)},
		"ns1.example.com|A": {testutil.A("ns1.example.com", "203.0.113.53", 300)},
	})}
	exch := func(_ context.Context, _ string, msg *dns.Msg, _ string) (*dns.Msg, error) {
		switch msg.Question[0].Qtype {
		case dns.TypeANY:
			return nil, errors.New("ANY filtered: timeout")
		case dns.TypeTXT:
			resp := new(dns.Msg)
			resp.SetReply(msg)
			resp.Authoritative = true
			resp.Answer = append(resp.Answer,
				testutil.TXT("example.com", 300, strings.Repeat("a", 200)),
				testutil.TXT("example.com", 300, strings.Repeat("b", 200)))
			return resp, nil
		default:
			resp := new(dns.Msg)
			resp.SetReply(msg)
			resp.Authoritative = true
			resp.Answer = append(resp.Answer, testutil.A("example.com", "198.51.100.10", 300))
			return resp, nil
		}
	}
	ctx := makeCtx(t, mock, exch)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if hasTitle(res, "ANY query returns resource records") != nil {
		t.Errorf("ANY error must not produce ANY finding: %+v", res.Findings)
	}
	if hasTitle(res, "TXT response amplification") == nil {
		t.Errorf("TXT probe must still run after ANY error, got %+v data=%+v warnings=%v", res.Findings, res.Data, res.Warnings)
	}
	if len(res.Warnings) == 0 {
		t.Error("expected warning for ANY probe error")
	}
}

func TestAmplificationNameserverResolutionFailureIsWarning(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: func(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
		q := msg.Question[0]
		if dns.TypeToString[q.Qtype] == "NS" {
			return testutil.Reply(msg, testutil.NS("example.com", "ns1.example.com", 300)), nil
		}
		return nil, errors.New("i/o timeout")
	}}
	var calls int32
	exch := func(_ context.Context, _ string, _ *dns.Msg, _ string) (*dns.Msg, error) {
		atomic.AddInt32(&calls, 1)
		return nil, errors.New("must not be called")
	}
	ctx := makeCtx(t, mock, exch)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if atomic.LoadInt32(&calls) != 0 {
		t.Errorf("unresolved nameserver must not be probed, got %d exchanges", calls)
	}
	if len(res.Findings) != 0 {
		t.Errorf("resolution failure must not produce findings: %+v", res.Findings)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "could not resolve nameserver") {
		t.Errorf("expected nameserver resolution warning, got %v", res.Warnings)
	}
	if res.Data["skipped"] == nil {
		t.Errorf("expected skipped reason, data=%v", res.Data)
	}
}

func TestAmplificationLocalResolverNotProbed(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NS":    {testutil.NS("example.com", "ns1.example.com", 300)},
		"ns1.example.com|A": {testutil.A("ns1.example.com", "127.0.0.53", 300)},
	})}
	var calls int32
	exch := func(_ context.Context, _ string, _ *dns.Msg, _ string) (*dns.Msg, error) {
		atomic.AddInt32(&calls, 1)
		return nil, errors.New("must not be called")
	}
	ctx := makeCtxWith(t, mock, exch, []string{"example.com"}, []string{"127.0.0.0/8"}, true, []string{"127.0.0.53:53"})
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if atomic.LoadInt32(&calls) != 0 {
		t.Errorf("loopback nameserver must not be probed, got %d exchanges", calls)
	}
	if len(res.Findings) != 0 {
		t.Errorf("local resolver must not produce findings: %+v", res.Findings)
	}
	if res.Data["local_resolver"] != "127.0.0.53:53" {
		t.Errorf("local_resolver = %v", res.Data["local_resolver"])
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "loopback") {
		t.Errorf("expected loopback warning, got %v", res.Warnings)
	}
}

func TestAmplificationDistinctNameserversNotCollapsed(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NS": {
			testutil.NS("example.com", "ns1.example.com", 300),
			testutil.NS("example.com", "ns2.example.com", 300),
		},
		"ns1.example.com|A": {testutil.A("ns1.example.com", "203.0.113.53", 300)},
		"ns2.example.com|A": {testutil.A("ns2.example.com", "203.0.113.54", 300)},
	})}
	exch := func(_ context.Context, _ string, msg *dns.Msg, _ string) (*dns.Msg, error) {
		resp := new(dns.Msg)
		resp.SetReply(msg)
		resp.Authoritative = true
		if msg.Question[0].Qtype == dns.TypeANY {
			for i := 0; i < 10; i++ {
				resp.Answer = append(resp.Answer, testutil.A("example.com", fmt.Sprintf("198.51.100.%d", i+1), 300))
			}
		}
		return resp, nil
	}
	ctx := makeCtx(t, mock, exch)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	assets := map[string]bool{}
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "ANY query returns resource records") {
			assets[f.AffectedAsset] = true
			if f.Target != "example.com" {
				t.Errorf("target = %q, want example.com", f.Target)
			}
		}
	}
	if len(assets) != 2 || !assets["203.0.113.53"] || !assets["203.0.113.54"] {
		t.Errorf("expected separate findings per nameserver IP, got assets %v findings %+v", assets, res.Findings)
	}
}
