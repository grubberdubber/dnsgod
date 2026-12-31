package delegation

import (
	"context"
	"errors"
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
	return makeCtxWith(t, mock, exch, []string{"example.com"}, []string{"203.0.113.0/24", "198.51.100.0/24"}, false, nil)
}

func hasTitle(rs models.Result, sub string) *models.Finding {
	for i := range rs.Findings {
		if strings.Contains(rs.Findings[i].Title, sub) {
			return &rs.Findings[i]
		}
	}
	return nil
}

func hasSeverity(rs models.Result, sev models.Severity) bool {
	for _, f := range rs.Findings {
		if f.Severity == sev {
			return true
		}
	}
	return false
}

func replyWithSOA(req *dns.Msg, soa *dns.SOA) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true
	if soa != nil {
		resp.Ns = append(resp.Ns, soa)
	}
	return resp
}

func TestDelegationHealthyZone(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NS":    {testutil.NS("example.com", "ns1.example.com", 300), testutil.NS("example.com", "ns2.example.com", 300)},
		"ns1.example.com|A": {testutil.A("ns1.example.com", "203.0.113.53", 300)},
		"ns2.example.com|A": {testutil.A("ns2.example.com", "198.51.100.54", 300)},
		"example.com|SOA":   {testutil.SOA("example.com", "ns1.example.com", "hostmaster.example.com")},
	})}
	exch := func(_ context.Context, _ string, msg *dns.Msg, _ string) (*dns.Msg, error) {
		reply := new(dns.Msg)
		reply.SetReply(msg)
		reply.Authoritative = true
		reply.Answer = append(reply.Answer, testutil.SOA("example.com", "ns1.example.com", "hostmaster.example.com"))
		return reply, nil
	}
	ctx := makeCtx(t, mock, exch)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("healthy delegated zone should produce no findings, got %+v", res.Findings)
	}
	if res.Data["delegation_status"] != "delegated" {
		t.Errorf("delegation_status = %v", res.Data["delegation_status"])
	}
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
	if hasTitle(res, "out of sync") == nil {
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
	if hasTitle(res, "Single nameserver") == nil {
		t.Errorf("expected single NS finding, got %+v", res.Findings)
	}
	lame := hasTitle(res, "Lame delegation")
	if lame == nil {
		t.Fatalf("expected lame delegation finding, got %+v", res.Findings)
	}
	if lame.Severity != models.SeverityHigh || lame.Status != "verified" || lame.Confidence != models.ConfidenceHigh {
		t.Errorf("lame finding = sev %s status %s conf %s", lame.Severity, lame.Status, lame.Confidence)
	}
	if lame.Target != "example.com" || lame.AffectedAsset != "ns1.example.com" || lame.AssetType != "nameserver" {
		t.Errorf("lame target/asset = %q / %q / %q", lame.Target, lame.AffectedAsset, lame.AssetType)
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
	glue := hasTitle(res2, "Missing glue")
	if glue == nil {
		t.Fatalf("expected missing glue finding, got %+v", res2.Findings)
	}
	if glue.Target != "example.com" || glue.AffectedAsset != "ns1.example.com" || glue.AssetType != "nameserver" {
		t.Errorf("glue target/asset = %q / %q / %q", glue.Target, glue.AffectedAsset, glue.AssetType)
	}
}

func TestDelegationNoNSIsNotHigh(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{})}
	ctx := makeCtx(t, mock, nil)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if hasSeverity(res, models.SeverityHigh) || hasSeverity(res, models.SeverityMedium) {
		t.Errorf("NXDOMAIN must not be reported as missing NS/high: %+v", res.Findings)
	}
	f := hasTitle(res, "not applicable")
	if f == nil {
		t.Fatalf("expected not-applicable finding, got %+v", res.Findings)
	}
	if f.Severity != models.SeverityInfo || f.Status != "not_applicable" || f.Classification != models.ClassificationObservation {
		t.Errorf("finding = sev %s status %s class %s", f.Severity, f.Status, f.Classification)
	}
}

func TestDelegationLeafSubdomainParentSOA(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: func(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
		if len(msg.Question) > 0 && msg.Question[0].Qtype == dns.TypeNS {
			return replyWithSOA(msg, testutil.SOA("example.com", "ns1.example.com", "hostmaster.example.com")), nil
		}
		return testutil.NXDomain(msg), nil
	}}
	ctx := makeCtx(t, mock, nil)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "www.example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("leaf subdomain should produce one info observation, got %+v", res.Findings)
	}
	f := res.Findings[0]
	if f.Severity != models.SeverityInfo || f.Status != "not_applicable" || f.Confidence != models.ConfidenceHigh {
		t.Errorf("finding = sev %s status %s conf %s", f.Severity, f.Status, f.Confidence)
	}
	if f.Classification != models.ClassificationObservation || f.AssetType != "subdomain" {
		t.Errorf("classification/asset type = %s / %s", f.Classification, f.AssetType)
	}
	if f.Target != "www.example.com" || f.AffectedAsset != "www.example.com" {
		t.Errorf("target/asset = %q / %q", f.Target, f.AffectedAsset)
	}
	if res.Data["delegation_status"] != "not_delegated" || res.Data["parent_soa"] != "example.com" {
		t.Errorf("data = %v", res.Data)
	}
}

func TestDelegationIPTargetNotApplicable(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{})}
	ctx := makeCtxWith(t, mock, nil, []string{"82.178.141.166"}, nil, false, nil)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "82.178.141.166"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if mock.Count() != 0 {
		t.Errorf("IP target must not trigger NS queries, saw %d", mock.Count())
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected one not-applicable finding, got %+v", res.Findings)
	}
	f := res.Findings[0]
	if f.Severity != models.SeverityInfo || f.Status != "not_applicable" || f.AssetType != "ip" {
		t.Errorf("finding = sev %s status %s asset_type %s", f.Severity, f.Status, f.AssetType)
	}
	if f.Target != "82.178.141.166" || f.AffectedAsset != "82.178.141.166" {
		t.Errorf("target/asset = %q / %q", f.Target, f.AffectedAsset)
	}
}

func TestDelegationNSLookupTimeoutRefusedAndFiltered(t *testing.T) {
	cases := []struct {
		name    string
		handler func(context.Context, *dns.Msg) (*dns.Msg, error)
		servers []string
		wantSub string
	}{
		{
			name:    "timeout via local stub resolver",
			handler: testutil.FailHandler(errors.New("i/o timeout")),
			servers: []string{"127.0.0.53:53"},
			wantSub: "inconclusive",
		},
		{
			name: "refused",
			handler: func(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
				resp := new(dns.Msg)
				resp.SetReply(msg)
				resp.Rcode = dns.RcodeRefused
				return resp, nil
			},
			wantSub: "REFUSED",
		},
		{
			name: "empty filtered response",
			handler: func(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
				resp := new(dns.Msg)
				resp.SetReply(msg)
				return resp, nil
			},
			wantSub: "inconclusive",
		},
		{
			name: "truncated response",
			handler: func(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
				resp := new(dns.Msg)
				resp.SetReply(msg)
				resp.Truncated = true
				return resp, nil
			},
			wantSub: "truncated",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mock := &testutil.MockQuerier{Handler: tc.handler}
			ctx := makeCtxWith(t, mock, nil, []string{"example.com"}, []string{"203.0.113.0/24"}, false, tc.servers)
			res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			if hasSeverity(res, models.SeverityHigh) || hasSeverity(res, models.SeverityMedium) {
				t.Errorf("transport/rcode failure must not be high/medium: %+v", res.Findings)
			}
			if len(res.Findings) == 0 {
				t.Fatal("expected an inconclusive finding")
			}
			for _, f := range res.Findings {
				if f.Status != "inconclusive" || f.Confidence != models.ConfidenceLow || f.Classification != models.ClassificationObservation {
					t.Errorf("finding = sev %s status %s conf %s class %s", f.Severity, f.Status, f.Confidence, f.Classification)
				}
				if !strings.Contains(f.Title, tc.wantSub) && !strings.Contains(f.Description, tc.wantSub) {
					t.Errorf("finding does not mention %q: %s / %s", tc.wantSub, f.Title, f.Description)
				}
			}
			if len(res.Warnings) == 0 {
				t.Error("expected execution warning for inconclusive delegation lookup")
			}
			if tc.servers != nil {
				joined := strings.Join(res.Warnings, "\n")
				if !strings.Contains(joined, "127.0.0.53") {
					t.Errorf("warning should identify local stub resolver: %v", res.Warnings)
				}
			}
		})
	}
}

func TestDelegationLocalResolverNoAddressNotHigh(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: func(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
		q := msg.Question[0]
		if dns.TypeToString[q.Qtype] == "NS" && strings.EqualFold(q.Name, "example.com.") {
			return testutil.Reply(msg,
				testutil.NS("example.com", "ns1.example.com", 300),
				testutil.NS("example.com", "ns2.example.com", 300)), nil
		}
		return testutil.NXDomain(msg), nil
	}}
	ctx := makeCtxWith(t, mock, nil, []string{"example.com"}, []string{"203.0.113.0/24"}, false, []string{"127.0.0.53:53"})
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if hasSeverity(res, models.SeverityHigh) || hasSeverity(res, models.SeverityMedium) {
		t.Errorf("local resolver empty address answer must not produce high/medium finding: %+v", res.Findings)
	}
	f := hasTitle(res, "Nameserver address resolution inconclusive")
	if f == nil {
		t.Fatalf("expected inconclusive nameserver resolution finding, got %+v", res.Findings)
	}
	if f.Severity != models.SeverityLow || f.Status != "inconclusive" || f.Confidence != models.ConfidenceLow || f.AssetType != "nameserver" {
		t.Errorf("finding = sev %s status %s conf %s asset_type %s", f.Severity, f.Status, f.Confidence, f.AssetType)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "127.0.0.53") {
		t.Errorf("expected local resolver warning, got %v", res.Warnings)
	}
}

func TestDelegationSOATimeoutDoesNotReportMissingSOA(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: func(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
		q := msg.Question[0]
		switch dns.TypeToString[q.Qtype] {
		case "NS":
			return testutil.Reply(msg,
				testutil.NS("example.com", "ns1.example.com", 300),
				testutil.NS("example.com", "ns2.example.com", 300)), nil
		case "A":
			if strings.EqualFold(q.Name, "ns1.example.com.") {
				return testutil.Reply(msg, testutil.A("ns1.example.com", "203.0.113.53", 300)), nil
			}
			return testutil.Reply(msg, testutil.A("ns2.example.com", "198.51.100.54", 300)), nil
		case "SOA":
			return nil, errors.New("i/o timeout")
		}
		return testutil.NXDomain(msg), nil
	}}
	ctx := makeCtx(t, mock, nil)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if f := hasTitle(res, "No SOA record"); f != nil {
		t.Errorf("SOA timeout must not be reported as missing SOA: %+v", f)
	}
	if len(res.Warnings) == 0 || !strings.Contains(strings.Join(res.Warnings, "\n"), "SOA query") {
		t.Errorf("expected SOA execution warning, got %v", res.Warnings)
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
	if hasTitle(res, "inconclusive") == nil {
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
			if f.Target != "example.com" || f.AssetType != "nameserver" {
				t.Errorf("probe finding target/asset = %q / %q / %q", f.Target, f.AffectedAsset, f.AssetType)
			}
		}
	}
	if len(res.Warnings) == 0 {
		t.Error("expected execution warning for probe timeout")
	}
}

func TestDelegationLocalProbeAddressSkipped(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NS":    {testutil.NS("example.com", "ns1.example.com", 300)},
		"ns1.example.com|A": {testutil.A("ns1.example.com", "127.0.0.53", 300)},
		"example.com|SOA":   {testutil.SOA("example.com", "ns1.example.com", "hostmaster.example.com")},
	})}
	var calls int32
	exch := func(_ context.Context, _ string, _ *dns.Msg, _ string) (*dns.Msg, error) {
		atomic.AddInt32(&calls, 1)
		return nil, errors.New("must not be called")
	}
	ctx := makeCtxWith(t, mock, exch, []string{"example.com"}, []string{"127.0.0.0/8"}, true, nil)
	res, err := (&Module{}).Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if atomic.LoadInt32(&calls) != 0 {
		t.Errorf("loopback NS address must not be probed, got %d exchanges", calls)
	}
	if hasTitle(res, "Lame delegation") != nil {
		t.Errorf("loopback address must not produce lame finding: %+v", res.Findings)
	}
	probes, _ := res.Data["probes"].([]map[string]any)
	if len(probes) != 1 || probes[0]["local"] != true || probes[0]["inconclusive"] != true {
		t.Errorf("expected local inconclusive probe entry, got %v", probes)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "local resolver") {
		t.Errorf("expected local resolver warning, got %v", res.Warnings)
	}
}
