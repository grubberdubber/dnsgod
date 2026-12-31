package resolver

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type serverPair struct {
	addr string
	stop func()
}

// startDNSServers binds UDP and TCP on the same loopback port with separate
// handlers so tests can exercise truncation fallback.
func startDNSServers(t *testing.T, udpHandler, tcpHandler dns.HandlerFunc) serverPair {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	addr := pc.LocalAddr().String()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		_ = pc.Close()
		t.Fatalf("listen tcp %s: %v", addr, err)
	}
	udpReady := make(chan struct{})
	tcpReady := make(chan struct{})
	udpSrv := &dns.Server{PacketConn: pc, Handler: udpHandler, NotifyStartedFunc: func() { close(udpReady) }}
	tcpSrv := &dns.Server{Listener: ln, Handler: tcpHandler, NotifyStartedFunc: func() { close(tcpReady) }}
	if tcpHandler == nil {
		tcpSrv.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			_ = w.WriteMsg(m)
		})
	}
	go func() { _ = udpSrv.ActivateAndServe() }()
	go func() { _ = tcpSrv.ActivateAndServe() }()
	<-udpReady
	<-tcpReady
	return serverPair{
		addr: addr,
		stop: func() {
			_ = udpSrv.Shutdown()
			_ = tcpSrv.Shutdown()
		},
	}
}

func TestQueryFallsBackToTCPOnTruncation(t *testing.T) {
	var udpQueries, tcpQueries int32
	pair := startDNSServers(t, func(w dns.ResponseWriter, r *dns.Msg) {
		atomic.AddInt32(&udpQueries, 1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Truncated = true
		_ = w.WriteMsg(m)
	}, func(w dns.ResponseWriter, r *dns.Msg) {
		atomic.AddInt32(&tcpQueries, 1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = append(m.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{"v=spf1 -all"},
		})
		_ = w.WriteMsg(m)
	})
	defer pair.stop()

	pool := New(Config{Servers: []string{pair.addr}, Timeout: time.Second, Attempts: 1})
	answer, err := pool.Query(context.Background(), "example.test", dns.TypeTXT)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(answer) != 1 {
		t.Fatalf("answer = %v, want one TXT record from TCP fallback", answer)
	}
	if got := atomic.LoadInt32(&udpQueries); got != 1 {
		t.Errorf("udp queries = %d, want 1", got)
	}
	if got := atomic.LoadInt32(&tcpQueries); got != 1 {
		t.Errorf("tcp queries = %d, want 1", got)
	}

	// ExchangeTo must apply the same truncation fallback.
	atomic.StoreInt32(&tcpQueries, 0)
	atomic.StoreInt32(&udpQueries, 0)
	msg := new(dns.Msg)
	msg.SetQuestion("example.test.", dns.TypeTXT)
	msg.RecursionDesired = true
	resp, err := pool.ExchangeTo(context.Background(), pair.addr, msg, "udp")
	if err != nil {
		t.Fatalf("ExchangeTo: %v", err)
	}
	if resp.Truncated || len(resp.Answer) != 1 {
		t.Fatalf("ExchangeTo response = truncated:%v answers:%d", resp.Truncated, len(resp.Answer))
	}
	if atomic.LoadInt32(&tcpQueries) != 1 {
		t.Errorf("ExchangeTo did not fall back to TCP")
	}
}

func TestExchangeUDPExposesTruncationWithoutTCPFallback(t *testing.T) {
	var udpQueries, tcpQueries int32
	pair := startDNSServers(t, func(w dns.ResponseWriter, r *dns.Msg) {
		atomic.AddInt32(&udpQueries, 1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Truncated = true
		_ = w.WriteMsg(m)
	}, func(w dns.ResponseWriter, r *dns.Msg) {
		atomic.AddInt32(&tcpQueries, 1)
		m := new(dns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	})
	defer pair.stop()

	pool := New(Config{Servers: []string{pair.addr}, Timeout: time.Second, Attempts: 1})
	msg := new(dns.Msg)
	msg.SetQuestion("trunc.example.test.", dns.TypeTXT)
	resp, err := pool.ExchangeUDP(context.Background(), msg)
	if err != nil {
		t.Fatalf("ExchangeUDP: %v", err)
	}
	if !resp.Truncated {
		t.Fatal("ExchangeUDP response should preserve the TC bit")
	}
	if got := atomic.LoadInt32(&tcpQueries); got != 0 {
		t.Errorf("ExchangeUDP triggered %d TCP queries, want 0", got)
	}
}

func TestQueryCachesAndCoalescesInFlight(t *testing.T) {
	var requests int32
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	pair := startDNSServers(t, func(w dns.ResponseWriter, r *dns.Msg) {
		n := atomic.AddInt32(&requests, 1)
		if n == 1 {
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
		}
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
			A:   net.ParseIP("203.0.113.10"),
		})
		_ = w.WriteMsg(m)
	}, nil)
	defer pair.stop()

	pool := New(Config{Servers: []string{pair.addr}, Timeout: 2 * time.Second, Attempts: 1})
	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ansZ, err := pool.Query(context.Background(), "Cache.Example.Test.", dns.TypeA)
			if err != nil {
				errs <- err
				return
			}
			if len(ansZ) != 1 {
				errs <- context.DeadlineExceeded
			}
		}()
	}
	<-started
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent query failed: %v", err)
	}
	if got := atomic.LoadInt32(&requests); got != 1 {
		t.Fatalf("requests = %d, want 1 (in-flight coalescing)", got)
	}
	if _, err := pool.Query(context.Background(), "cache.example.test", dns.TypeA); err != nil {
		t.Fatalf("cached query: %v", err)
	}
	if got := atomic.LoadInt32(&requests); got != 1 {
		t.Fatalf("requests after cache hit = %d, want 1", got)
	}
	pool.FlushCache()
	if _, err := pool.Query(context.Background(), "cache.example.test", dns.TypeA); err != nil {
		t.Fatalf("query after flush: %v", err)
	}
	if got := atomic.LoadInt32(&requests); got != 2 {
		t.Fatalf("requests after flush = %d, want 2", got)
	}
}

func TestQueryDoesNotCacheZeroTTLAndCachesNegative(t *testing.T) {
	var aRequests, emptyRequests int32
	pair := startDNSServers(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if strings.EqualFold(r.Question[0].Name, "zero.example.test.") {
			atomic.AddInt32(&aRequests, 1)
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0},
				A:   net.ParseIP("203.0.113.20"),
			})
		} else {
			atomic.AddInt32(&emptyRequests, 1)
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	}, nil)
	defer pair.stop()

	pool := New(Config{Servers: []string{pair.addr}, Timeout: time.Second, Attempts: 1})
	for i := 0; i < 2; i++ {
		if _, err := pool.Query(context.Background(), "zero.example.test", dns.TypeA); err != nil {
			t.Fatalf("zero ttl query %d: %v", i, err)
		}
	}
	if got := atomic.LoadInt32(&aRequests); got != 2 {
		t.Errorf("TTL=0 answer requests = %d, want 2 (must not be cached)", got)
	}
	for i := 0; i < 2; i++ {
		answer, err := pool.Query(context.Background(), "missing.example.test", dns.TypeA)
		if err != nil {
			t.Fatalf("negative query %d: %v", i, err)
		}
		if len(answer) != 0 {
			t.Errorf("negative answer = %v, want empty", answer)
		}
	}
	if got := atomic.LoadInt32(&emptyRequests); got != 1 {
		t.Errorf("negative requests = %d, want 1 (cached NXDOMAIN)", got)
	}
}

func TestExchangeRetriesServerFailureAndRejectsBadQuestion(t *testing.T) {
	var servfailRequests int32
	pair := startDNSServers(t, func(w dns.ResponseWriter, r *dns.Msg) {
		atomic.AddInt32(&servfailRequests, 1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(m)
	}, nil)
	defer pair.stop()

	pool := New(Config{Servers: []string{pair.addr}, Timeout: time.Second, Attempts: 2})
	msg := new(dns.Msg)
	msg.SetQuestion("example.test.", dns.TypeA)
	if _, err := pool.Exchange(context.Background(), msg); err == nil {
		t.Fatal("expected SERVFAIL exchange to fail")
	}
	if got := atomic.LoadInt32(&servfailRequests); got != 2 {
		t.Errorf("SERVFAIL attempts = %d, want 2", got)
	}

	req := new(dns.Msg)
	req.SetQuestion("example.test.", dns.TypeA)
	req.Id = 4242
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Question[0].Name = "other.test."
	if err := validateResponse(req, resp); err == nil {
		t.Error("question mismatch must be rejected")
	}
	ok := new(dns.Msg)
	ok.SetReply(req)
	if err := validateResponse(req, ok); err != nil {
		t.Errorf("matching response rejected: %v", err)
	}
	badID := new(dns.Msg)
	badID.SetReply(req)
	badID.Id = req.Id + 1
	if err := validateResponse(req, badID); err == nil {
		t.Error("mismatched response ID must be rejected")
	}
	notResponse := &dns.Msg{Id: req.Id, Question: req.Question}
	if err := validateResponse(req, notResponse); err == nil {
		t.Error("query message without QR bit must be rejected")
	}
	noQuestion := new(dns.Msg)
	noQuestion.SetReply(req)
	noQuestion.Question = nil
	if err := validateResponse(req, noQuestion); err == nil {
		t.Error("response without echoed question must be rejected")
	}
}
