package query

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
)

func TestDoHClientExchange(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		req := new(dns.Msg)
		if err := req.Unpack(body); err != nil {
			http.Error(w, "bad dns message", http.StatusBadRequest)
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Answer = append(resp.Answer, testutil.A(req.Question[0].Name, "203.0.113.9", 300))
		raw, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	client := NewDoHClient(srv.URL+"/dns-query", 2*time.Second)
	res, err := Run(context.Background(), client, "example.com", Options{QType: dns.TypeA})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Answer) != 1 || res.Rcode != "NOERROR" {
		t.Errorf("unexpected result: %+v", res)
	}
}

func TestDoTAddrNormalization(t *testing.T) {
	c := NewDoTClient("dns.example.com", time.Second)
	if c.Addr != "dns.example.com:853" {
		t.Errorf("addr = %q", c.Addr)
	}
	if c.ServerName != "dns.example.com" {
		t.Errorf("server name = %q", c.ServerName)
	}
	c = NewDoTClient("1.1.1.1:8853", time.Second)
	if c.ServerName != "" {
		t.Errorf("IP server name must be empty, got %q", c.ServerName)
	}
}

func TestDoQAddrNormalization(t *testing.T) {
	c := NewDoQClient("dns.example.com", time.Second)
	if c.Addr != "dns.example.com:853" || c.ServerName != "dns.example.com" {
		t.Errorf("client = %+v", c)
	}
	c = NewDoQClient("dns.example.com:8853", time.Second)
	if c.Addr != "dns.example.com:8853" {
		t.Errorf("addr = %q", c.Addr)
	}
}
