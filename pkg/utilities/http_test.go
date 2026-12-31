package utilities

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPGetRetriesTransientStatusAndHonorsHeaders(t *testing.T) {
	var requests int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("User-Agent"); got != DefaultUserAgent {
			t.Errorf("User-Agent = %q, want %q", got, DefaultUserAgent)
		}
		if got := r.Header.Get("Accept"); got != "application/json" {
			t.Errorf("Accept = %q", got)
		}
		if atomic.AddInt32(&requests, 1) == 1 {
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	res, err := HTTPGet(context.Background(), srv.URL, HTTPOptions{
		Timeout:  time.Second,
		Attempts: 3,
		Headers:  map[string]string{"Accept": "application/json"},
	})
	if err != nil {
		t.Fatalf("HTTPGet: %v", err)
	}
	if res.StatusCode != http.StatusOK || res.Attempts != 2 || string(res.Body) != `{"ok":true}` {
		t.Errorf("unexpected result: %+v body=%q", res, res.Body)
	}
	if got := atomic.LoadInt32(&requests); got != 2 {
		t.Errorf("requests = %d, want 2", got)
	}
}

func TestHTTPGetDoesNotRetryNotFoundOrExceedBodyLimit(t *testing.T) {
	var requests int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		switch r.URL.Path {
		case "/missing":
			http.NotFound(w, r)
		case "/large":
			_, _ = w.Write([]byte(strings.Repeat("x", 100)))
		default:
			http.Error(w, "server error", http.StatusBadGateway)
		}
	}))
	defer srv.Close()

	res, err := HTTPGet(context.Background(), srv.URL+"/missing", HTTPOptions{Timeout: time.Second, Attempts: 3})
	if err != nil {
		t.Fatalf("404 should not be a transport error: %v", err)
	}
	if res.StatusCode != http.StatusNotFound || res.Attempts != 1 {
		t.Errorf("404 result = %+v, want status 404 after 1 attempt", res)
	}
	if got := atomic.LoadInt32(&requests); got != 1 {
		t.Errorf("404 requests = %d, want 1", got)
	}

	if _, err := HTTPGet(context.Background(), srv.URL+"/large", HTTPOptions{Timeout: time.Second, Attempts: 1, MaxBytes: 10}); err == nil {
		t.Error("expected body limit error")
	}

	fail, err := HTTPGet(context.Background(), srv.URL+"/fail", HTTPOptions{Timeout: time.Second, Attempts: 2})
	if err != nil {
		t.Fatalf("exhausted 5xx should return status result, got %v", err)
	}
	if fail.StatusCode != http.StatusBadGateway || fail.Attempts != 2 {
		t.Errorf("5xx result = %+v", fail)
	}
	if got := atomic.LoadInt32(&requests); got != 4 {
		t.Errorf("total requests = %d, want 4 (1 + 1 + 2)", got)
	}
}

func TestHTTPGetRespectsContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := HTTPGet(ctx, "http://127.0.0.1:1/", HTTPOptions{Timeout: time.Second, Attempts: 3}); err == nil {
		t.Fatal("expected context error")
	}
}
