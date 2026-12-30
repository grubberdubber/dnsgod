package mdns

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func testCtx(t *testing.T) context.Context {
	t.Helper()
	g, err := scope.New([]string{"example.com"}, []string{"127.0.0.0/8"}, true)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
}

func startUDPResponder(t *testing.T, answers []dns.RR) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ready := make(chan struct{})
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			m.Answer = answers
			_ = w.WriteMsg(m)
		}),
		NotifyStartedFunc: func() { close(ready) },
	}
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-ready:
	case <-context.Background().Done():
	}
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestMDNSUnicastResponder(t *testing.T) {
	addr := startUDPResponder(t, []dns.RR{
		&dns.PTR{Hdr: dns.RR_Header{Name: "_services._dns-sd._udp.local.", Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 120}, Ptr: "_http._tcp.local."},
		&dns.SRV{Hdr: dns.RR_Header{Name: "_http._tcp.local.", Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 120}, Target: "printer.local.", Port: 80},
		&dns.TXT{Hdr: dns.RR_Header{Name: "_http._tcp.local.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 120}, Txt: []string{"model=test"}},
	})
	res, err := New().Run(testCtx(t), models.Target{Domain: "example.com"}, models.Options{Extra: map[string]string{"mdns_addr": addr}})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	found := false
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "mDNS service discovered: _http._tcp.local") {
			found = true
			if f.Severity != models.SeverityInfo || f.Status != "observed" {
				t.Errorf("unexpected finding attributes: %+v", f)
			}
		}
	}
	if !found {
		t.Fatalf("expected mDNS service finding, got %+v", res.Findings)
	}
}
