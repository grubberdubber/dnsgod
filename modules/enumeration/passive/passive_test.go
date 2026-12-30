package passive

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestFetchCTRetriesAndCaches(t *testing.T) {
	var requests int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&requests, 1)
		if n == 1 {
			http.Error(w, "temporary", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"common_name":"a.example.com","name_value":"a.example.com\nb.example.com"}]`))
	}))
	defer srv.Close()

	oldBase := crtBaseURL
	crtBaseURL = srv.URL
	ctCacheMu.Lock()
	ctCache = map[string]ctCacheEntry{}
	ctCacheMu.Unlock()
	t.Cleanup(func() { crtBaseURL = oldBase })

	entries, err := FetchCT(context.Background(), "example.com", 2*time.Second)
	if err != nil {
		t.Fatalf("FetchCT: %v", err)
	}
	if len(entries) != 1 || entries[0].CommonName != "a.example.com" {
		t.Errorf("unexpected entries: %+v", entries)
	}
	if got := atomic.LoadInt32(&requests); got != 2 {
		t.Errorf("requests after retry = %d, want 2", got)
	}
	// Second call must hit the cache.
	if _, err := FetchCT(context.Background(), "example.com", 2*time.Second); err != nil {
		t.Fatalf("cached FetchCT: %v", err)
	}
	if got := atomic.LoadInt32(&requests); got != 2 {
		t.Errorf("requests after cache hit = %d, want 2", got)
	}
}

func TestFetchCTFailsAfterRetriesOnBadGateway(t *testing.T) {
	var requests int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}))
	defer srv.Close()

	oldBase := crtBaseURL
	oldAttempts := ctMaxAttempts
	crtBaseURL = srv.URL
	ctMaxAttempts = 2
	ctCacheMu.Lock()
	ctCache = map[string]ctCacheEntry{}
	ctCacheMu.Unlock()
	t.Cleanup(func() { crtBaseURL = oldBase; ctMaxAttempts = oldAttempts })

	if _, err := FetchCT(context.Background(), "bad.example", time.Second); err == nil {
		t.Fatal("expected error after 502 responses")
	}
	if got := atomic.LoadInt32(&requests); got != 2 {
		t.Errorf("requests = %d, want 2", got)
	}
	ctCacheMu.Lock()
	_, cached := ctCache["bad.example"]
	ctCacheMu.Unlock()
	if cached {
		t.Error("failed response must not be cached")
	}
}
