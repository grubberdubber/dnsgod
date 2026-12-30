package amplification

import (
	"context"
	"fmt"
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
	g, err := scope.New([]string{"example.com"}, []string{"203.0.113.0/24"}, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	var q resolver.Querier = mock
	if exch != nil {
		q = &fakeResolver{MockQuerier: mock, exchange: exch}
	}
	return core.WithDeps(context.Background(), core.Deps{Resolver: q, Guard: g, Log: zerolog.Nop()})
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
