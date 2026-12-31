package resolverval

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func startTestResolver(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: handler, UDPSize: 4096}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func fixedHandler(ip string, poison bool) dns.HandlerFunc {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		q := r.Question[0]
		if poison && len(q.Name) > len(".invalid.") && q.Name[len(q.Name)-len(".invalid."):] == ".invalid." {
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("198.51.100.1"),
			})
		} else if q.Qtype == dns.TypeA && len(q.Name) >= len("example.com.") && q.Name[len(q.Name)-len("example.com."):] == "example.com." {
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP(ip),
			})
		} else {
			msg.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(msg)
	}
}

func TestCheckClassifiesResolvers(t *testing.T) {
	clean := startTestResolver(t, fixedHandler("203.0.113.5", false))
	hijack := startTestResolver(t, fixedHandler("203.0.113.5", true))
	mismatch := startTestResolver(t, fixedHandler("203.0.113.9", false))

	rs, err := Check(context.Background(), []string{clean, hijack, mismatch, clean, "bad"}, Options{
		Domain: "example.com", Reference: clean, Timeout: 500 * time.Millisecond, Concurrency: 4,
	})
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(rs) != 4 {
		t.Fatalf("results = %d, want 4 (deduped)", len(rs))
	}
	want := map[string]string{clean: StatusClean, hijack: StatusNXDomainHijack, mismatch: StatusMismatch, "bad": StatusFailed}
	for _, r := range rs {
		if r.Status != want[r.Resolver] {
			t.Errorf("%s status = %s, want %s (err=%s)", r.Resolver, r.Status, want[r.Resolver], r.Error)
		}
	}
	cleanList := CleanResolvers(rs)
	if len(cleanList) != 1 || cleanList[0] != clean {
		t.Errorf("clean resolvers = %v", cleanList)
	}
}
