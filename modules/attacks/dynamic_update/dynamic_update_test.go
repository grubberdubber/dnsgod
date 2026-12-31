package dynamic_update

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

func fakeUpdateServer(t *testing.T, rcode int) (string, chan *dns.Msg) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	seen := make(chan *dns.Msg, 4)
	go func() {
		defer pc.Close()
		buf := make([]byte, 4096)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			req := new(dns.Msg)
			if req.Unpack(buf[:n]) != nil {
				continue
			}
			seen <- req
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Rcode = rcode
			if b, err := resp.Pack(); err == nil {
				_, _ = pc.WriteTo(b, addr)
			}
		}
	}()
	t.Cleanup(func() { _ = pc.Close() })
	return pc.LocalAddr().String(), seen
}

func runProbe(t *testing.T, server string) models.Result {
	t.Helper()
	g, err := scope.New([]string{"example.com"}, []string{"127.0.0.1/32"}, true)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{
		Extra: map[string]string{"update_server": server},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return res
}

func TestDynamicUpdateDetectsOpenServer(t *testing.T) {
	server, seen := fakeUpdateServer(t, dns.RcodeSuccess)
	res := runProbe(t, server)
	req := <-seen
	if req.Opcode != dns.OpcodeUpdate {
		t.Fatalf("opcode = %v, want UPDATE", req.Opcode)
	}
	if len(req.Question) != 1 || req.Question[0].Name != "example.com." {
		t.Fatalf("zone question = %+v", req.Question)
	}
	if len(req.Answer) != 1 || req.Answer[0].Header().Class != dns.ClassNONE || req.Answer[0].Header().Rrtype != dns.TypeANY {
		t.Fatalf("prereq = %+v, want NONE ANY", req.Answer)
	}
	if len(req.Ns) != 0 {
		t.Fatalf("probe must not contain update RRs, got %d", len(req.Ns))
	}
	if len(res.Findings) != 1 || res.Findings[0].Severity != models.SeverityHigh {
		t.Fatalf("findings = %+v, want one high finding", res.Findings)
	}
}

func TestDynamicUpdateRefusedIsProtected(t *testing.T) {
	server, _ := fakeUpdateServer(t, dns.RcodeRefused)
	res := runProbe(t, server)
	if len(res.Findings) != 1 || res.Findings[0].Severity != models.SeverityInfo {
		t.Fatalf("findings = %+v, want one info finding", res.Findings)
	}
	if v, _ := res.Data["vulnerable"].(int); v != 0 {
		t.Errorf("vulnerable = %v, want 0", res.Data["vulnerable"])
	}
}

func TestDynamicUpdateRequiresScopeAndServer(t *testing.T) {
	g, _ := scope.New([]string{"allowed.example"}, nil, true)
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
	if _, err := New().Run(ctx, models.Target{Domain: "other.example"}, models.Options{
		Extra: map[string]string{"update_server": "127.0.0.1:5353"},
	}); err == nil {
		t.Fatal("expected scope error")
	}
}
