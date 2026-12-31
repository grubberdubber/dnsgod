package resolver_bench

import (
	"context"
	"encoding/binary"
	"net"
	"testing"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func fakeResolver(t *testing.T) (string, func() int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var count int
	go func() {
		defer pc.Close()
		buf := make([]byte, 4096)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			req := new(dns.Msg)
			if req.Unpack(buf[:n]) != nil || len(req.Question) == 0 {
				continue
			}
			count++
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Authoritative = true
			q := req.Question[0]
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0},
				A:   net.ParseIP("127.0.0.1").To4(),
			})
			if b, err := resp.Pack(); err == nil {
				_, _ = pc.WriteTo(b, addr)
			}
		}
	}()
	t.Cleanup(func() { _ = pc.Close() })
	return pc.LocalAddr().String(), func() int { return count }
}

func TestResolverBenchMeasuresLatency(t *testing.T) {
	server, _ := fakeResolver(t)
	g, err := scope.New([]string{"example.com"}, []string{"127.0.0.1/32"}, true)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{
		Extra: map[string]string{"resolver": server, "queries": "12", "concurrency": "3"},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	results, _ := res.Data["results"].([]map[string]any)
	if len(results) != 1 {
		t.Fatalf("results = %+v", res.Data["results"])
	}
	r := results[0]
	if r["answered"] != 12 || r["sent"] != 12 {
		t.Errorf("answered/sent = %v/%v, want 12/12", r["answered"], r["sent"])
	}
	if qps, _ := r["qps"].(float64); qps <= 0 {
		t.Errorf("qps = %v, want > 0", r["qps"])
	}
	if _, ok := r["p95_ms"].(float64); !ok {
		t.Errorf("missing p95_ms: %+v", r)
	}
	foundSummary := false
	for _, f := range res.Findings {
		if f.Title == "Resolver benchmark completed" {
			foundSummary = true
		}
		if f.Severity == models.SeverityHigh || f.Severity == models.SeverityCritical {
			t.Errorf("unexpected high finding for healthy resolver: %+v", f)
		}
	}
	if !foundSummary {
		t.Errorf("expected benchmark summary finding, got %+v", res.Findings)
	}
}

func TestResolverBenchRejectsOutOfScopeResolver(t *testing.T) {
	g, _ := scope.New([]string{"example.com"}, []string{"192.0.2.0/24"}, false)
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
	_, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{
		Extra: map[string]string{"resolver": "8.8.8.8:53"},
	})
	if err == nil {
		t.Fatal("expected scope error for resolver outside authorized CIDR")
	}
}

func TestResolverBenchRequiresDomainScope(t *testing.T) {
	g, _ := scope.New([]string{"allowed.example"}, nil, true)
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
	if _, err := New().Run(ctx, models.Target{Domain: "other.example"}, models.Options{}); err == nil {
		t.Fatal("expected scope error")
	}
}

func TestResolverBenchTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					var lb [2]byte
					if _, err := c.Read(lb[:]); err != nil {
						return
					}
					msg := make([]byte, binary.BigEndian.Uint16(lb[:]))
					if _, err := c.Read(msg); err != nil {
						return
					}
					req := new(dns.Msg)
					if req.Unpack(msg) != nil {
						return
					}
					resp := new(dns.Msg)
					resp.SetReply(req)
					resp.Rcode = dns.RcodeNameError
					b, perr := resp.Pack()
					if perr != nil {
						return
					}
					var l [2]byte
					binary.BigEndian.PutUint16(l[:], uint16(len(b)))
					if _, err := c.Write(append(l[:], b...)); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	g, err := scope.New([]string{"example.com"}, []string{"127.0.0.1/32"}, true)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{
		Extra: map[string]string{"resolver": ln.Addr().String(), "queries": "5", "concurrency": "2", "network": "tcp"},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	results, _ := res.Data["results"].([]map[string]any)
	if len(results) != 1 || results[0]["answered"] != 5 {
		t.Fatalf("results = %+v, want 5 answered", results)
	}
	if res.Data["network"] != "tcp" {
		t.Errorf("network = %v, want tcp", res.Data["network"])
	}
}
