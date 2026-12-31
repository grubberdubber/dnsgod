package zone_transfer

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func TestZoneTransferScopeRejection(t *testing.T) {
	guard, err := scope.New([]string{"other.com"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{
		Resolver: &testutil.MockQuerier{},
		Guard:    guard,
		Log:      zerolog.Nop(),
	})
	_, err = New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{Timeout: time.Second})
	if err == nil {
		t.Fatal("expected scope error")
	}
}

func TestZoneTransferNoNS(t *testing.T) {
	guard, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{
		Resolver: &testutil.MockQuerier{}, // default NXDOMAIN, no NS records
		Guard:    guard,
		Log:      zerolog.Nop(),
	})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("expected no findings without NS records, got %+v", res.Findings)
	}
	if _, ok := res.Data["skipped"]; !ok {
		t.Errorf("expected skipped marker in data, got %+v", res.Data)
	}
}

func TestZoneTransferRequiresDomain(t *testing.T) {
	guard, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{
		Resolver: &testutil.MockQuerier{},
		Guard:    guard,
		Log:      zerolog.Nop(),
	})
	if _, err := New().Run(ctx, models.Target{}, models.Options{}); err == nil {
		t.Fatal("expected error for empty domain")
	}
}

func TestZoneTransferSuccessAgainstLocalServer(t *testing.T) {
	soa := testutil.SOA("example.com", "ns1.example.com", "hostmaster.example.com")
	a := testutil.A("www.example.com", "203.0.113.10", 300)
	tr := &dns.Transfer{}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &dns.Server{
		Listener: l,
		Net:      "tcp",
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			if len(r.Question) == 0 {
				return
			}
			if r.Question[0].Qtype == dns.TypeAXFR {
				ch := make(chan *dns.Envelope, 1)
				ch <- &dns.Envelope{RR: []dns.RR{soa, a, soa}}
				close(ch)
				_ = tr.Out(w, r, ch)
				return
			}
			m := new(dns.Msg)
			m.SetReply(r)
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()

	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	nsRR := &dns.NS{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300}, Ns: "ns1.example.com."}
	guard, err := scope.New([]string{"example.com"}, nil, true)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|NS":    {nsRR},
		"ns1.example.com|A": {testutil.A("ns1.example.com", "127.0.0.1", 300)},
	})}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: mock, Guard: guard, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{
		Timeout: 2 * time.Second,
		Extra:   map[string]string{"port": port},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	found := false
	for _, f := range res.Findings {
		if f.Title == "Unrestricted zone transfer (AXFR)" && f.Severity == models.SeverityHigh && f.Status == "verified" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected verified High AXFR finding, got %+v", res.Findings)
	}
	results, _ := res.Data["results"].([]map[string]any)
	if len(results) != 1 || results[0]["axfr"] != true {
		t.Errorf("results = %+v", res.Data["results"])
	}
}
