package doh

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func writeDoHAnswer(w http.ResponseWriter, req *dns.Msg, ad bool) {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.AuthenticatedData = ad
	if len(req.Question) == 1 && req.Question[0].Qtype == dns.TypeA {
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("203.0.113.7"),
		})
	}
	packed, err := resp.Pack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(packed)
}

func TestProbeRetriesTransientFailureAndValidatesAnswer(t *testing.T) {
	var requests int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept"); got != "application/dns-message" {
			t.Errorf("Accept = %q", got)
		}
		if atomic.AddInt32(&requests, 1) == 1 {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		encoded := r.URL.Query().Get("dns")
		raw, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		req := new(dns.Msg)
		if err := req.Unpack(raw); err != nil {
			http.Error(w, "bad dns", http.StatusBadRequest)
			return
		}
		if req.Id != 0 {
			t.Errorf("DoH GET query ID = %d, want 0", req.Id)
		}
		writeDoHAnswer(w, req, true)
	}))
	defer srv.Close()

	res := probe(context.Background(), 2*time.Second, srv.URL, "example.com")
	if ok, _ := res["ok"].(bool); !ok {
		t.Fatalf("probe failed after transient 503: %+v", res)
	}
	if got := atomic.LoadInt32(&requests); got != 2 {
		t.Errorf("requests = %d, want 2", got)
	}
	if res["rcode"] != "NOERROR" || res["ad"] != true {
		t.Errorf("unexpected rcode/ad: %+v", res)
	}
	if answers, _ := res["answers"].(string); !strings.Contains(answers, "203.0.113.7") {
		t.Errorf("answers = %v", res["answers"])
	}
}

func TestProbeRejectsMismatchedQuestion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		if err != nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		req := new(dns.Msg)
		if err := req.Unpack(raw); err != nil {
			http.Error(w, "bad dns", http.StatusBadRequest)
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Question[0].Name = "other.example."
		packed, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	}))
	defer srv.Close()

	res := probe(context.Background(), time.Second, srv.URL, "example.com")
	if ok, _ := res["ok"].(bool); ok {
		t.Fatalf("probe accepted mismatched question: %+v", res)
	}
	if msg, _ := res["error"].(string); !strings.Contains(msg, "mismatch") {
		t.Errorf("error = %q, want question mismatch", msg)
	}
}

func TestDoHModuleEmitsAvailabilityAndDNSSECFindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		req := new(dns.Msg)
		if err := req.Unpack(raw); err != nil {
			http.Error(w, "bad dns", http.StatusBadRequest)
			return
		}
		writeDoHAnswer(w, req, true)
	}))
	defer srv.Close()

	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
	opts := models.Options{
		Timeout: time.Second,
		Extra:   map[string]string{"doh_endpoints": srv.URL},
	}
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, opts)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("findings = %d, want availability + AD finding: %+v", len(res.Findings), res.Findings)
	}
	for _, f := range res.Findings {
		if f.Severity != models.SeverityInfo {
			t.Errorf("finding severity = %s, want info", f.Severity)
		}
	}
	if results, _ := res.Data["results"].([]map[string]any); len(results) != 1 {
		t.Errorf("results = %v", res.Data["results"])
	}
}
