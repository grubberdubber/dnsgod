package llmnr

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

func TestLLMNRResponderDetected(t *testing.T) {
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
			m.Answer = []dns.RR{testutil.A("example.", "203.0.113.9", 30)}
			_ = w.WriteMsg(m)
		}),
		NotifyStartedFunc: func() { close(ready) },
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })

	res, err := New().Run(testCtx(t), models.Target{Domain: "example.com"}, models.Options{Extra: map[string]string{"llmnr_addr": pc.LocalAddr().String()}})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "LLMNR responder answered") {
		t.Fatalf("unexpected findings: %+v", res.Findings)
	}
	f := res.Findings[0]
	if f.Severity != models.SeverityLow || f.Status != "observed" || f.Remediation == "" {
		t.Errorf("unexpected finding attributes: %+v", f)
	}
}
