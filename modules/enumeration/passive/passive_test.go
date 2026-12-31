package passive

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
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
	oldFallback := certSpotterBaseURL
	crtBaseURL = srv.URL
	certSpotterBaseURL = srv.URL
	ctCacheMu.Lock()
	ctCache = map[string]ctCacheEntry{}
	ctCacheMu.Unlock()
	t.Cleanup(func() { crtBaseURL = oldBase; certSpotterBaseURL = oldFallback })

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

	var fallbackRequests int32
	fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&fallbackRequests, 1)
		http.Error(w, "bad request", http.StatusBadRequest)
	}))
	defer fallback.Close()

	oldBase := crtBaseURL
	oldAttempts := ctMaxAttempts
	oldFallback := certSpotterBaseURL
	crtBaseURL = srv.URL
	certSpotterBaseURL = fallback.URL
	ctMaxAttempts = 2
	ctCacheMu.Lock()
	ctCache = map[string]ctCacheEntry{}
	ctCacheMu.Unlock()
	t.Cleanup(func() {
		crtBaseURL = oldBase
		ctMaxAttempts = oldAttempts
		certSpotterBaseURL = oldFallback
	})

	if _, err := FetchCT(context.Background(), "bad.example", time.Second); err == nil {
		t.Fatal("expected error after 502 responses")
	}
	if got := atomic.LoadInt32(&requests); got != 2 {
		t.Errorf("crt.sh requests = %d, want 2", got)
	}
	if got := atomic.LoadInt32(&fallbackRequests); got != 1 {
		t.Errorf("certspotter fallback requests = %d, want 1", got)
	}
	ctCacheMu.Lock()
	_, cached := ctCache["bad.example"]
	ctCacheMu.Unlock()
	if cached {
		t.Error("failed response must not be cached")
	}
}

func TestPassiveRunEmitsOneInventoryFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"common_name":"a.example.com","name_value":"a.example.com\nb.example.com\nc.example.com"}]`))
	}))
	defer srv.Close()

	oldBase := crtBaseURL
	oldFallback := certSpotterBaseURL
	crtBaseURL = srv.URL
	certSpotterBaseURL = srv.URL
	ctCacheMu.Lock()
	ctCache = map[string]ctCacheEntry{}
	ctCacheMu.Unlock()
	t.Cleanup(func() { crtBaseURL = oldBase; certSpotterBaseURL = oldFallback })

	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected one CT summary finding, got %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.Severity != models.SeverityInfo || f.EffectiveClassification() != models.ClassificationInventory {
		t.Errorf("CT summary = %s/%s, want info/inventory", f.Severity, f.EffectiveClassification())
	}
	if hosts, _ := res.Data["hostnames_found"].(int); hosts != 3 {
		t.Errorf("hostnames_found = %v, want 3", res.Data["hostnames_found"])
	}
}

func TestFetchCTFallsBackToCertSpotter(t *testing.T) {
	var crtRequests, fallbackRequests int32
	crt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&crtRequests, 1)
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}))
	defer crt.Close()
	fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&fallbackRequests, 1)
		if got := r.URL.Query().Get("domain"); got != "example.com" {
			t.Errorf("fallback domain = %q, want example.com", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":"cert-1","dns_names":["a.example.com","b.example.com"],"not_after":"2027-01-02T15:04:05Z","issuer":{"name":"Example CA"}}]`))
	}))
	defer fallback.Close()

	oldBase := crtBaseURL
	oldFallback := certSpotterBaseURL
	oldAttempts := ctMaxAttempts
	oldFallbackAttempts := certSpotterAttempts
	crtBaseURL = crt.URL
	certSpotterBaseURL = fallback.URL
	ctMaxAttempts = 1
	certSpotterAttempts = 1
	ctCacheMu.Lock()
	ctCache = map[string]ctCacheEntry{}
	ctCacheMu.Unlock()
	t.Cleanup(func() {
		crtBaseURL = oldBase
		certSpotterBaseURL = oldFallback
		ctMaxAttempts = oldAttempts
		certSpotterAttempts = oldFallbackAttempts
	})

	entries, source, err := FetchCTWithSource(context.Background(), "example.com", time.Second)
	if err != nil {
		t.Fatalf("FetchCTWithSource: %v", err)
	}
	if source != ctSourceCertSpotter {
		t.Errorf("source = %q, want certspotter", source)
	}
	if len(entries) != 1 || entries[0].CommonName != "a.example.com" || entries[0].IssuerName != "Example CA" {
		t.Errorf("entries = %+v", entries)
	}
	if got := atomic.LoadInt32(&crtRequests); got != 1 {
		t.Errorf("crt.sh requests = %d, want 1", got)
	}
	if got := atomic.LoadInt32(&fallbackRequests); got != 1 {
		t.Errorf("certspotter requests = %d, want 1", got)
	}
	// Cached result is reused with its source.
	entries2, source2, err := FetchCTWithSource(context.Background(), "example.com", time.Second)
	if err != nil || source2 != ctSourceCertSpotter || len(entries2) != 1 {
		t.Fatalf("cached result = %+v / %q / %v", entries2, source2, err)
	}
	if got := atomic.LoadInt32(&fallbackRequests); got != 1 {
		t.Errorf("certspotter requests after cache hit = %d, want 1", got)
	}
}

func TestFetchCTCoalescesConcurrentLookups(t *testing.T) {
	var requests int32
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		started <- struct{}{}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"common_name":"a.example.com","name_value":"a.example.com"}]`))
	}))
	defer srv.Close()

	oldBase := crtBaseURL
	crtBaseURL = srv.URL
	ctCacheMu.Lock()
	ctCache = map[string]ctCacheEntry{}
	ctInflight = map[string]*ctCall{}
	ctCacheMu.Unlock()
	t.Cleanup(func() { crtBaseURL = oldBase })

	type result struct {
		entries []CTEntry
		source  string
		err     error
	}
	results := make(chan result, 2)
	for i := 0; i < 2; i++ {
		go func() {
			e, s, err := FetchCTWithSource(context.Background(), "concurrent.example", time.Second)
			results <- result{e, s, err}
		}()
	}
	// Wait until at least one request reached the server, then allow both
	// callers to complete. Give the second caller time to join the in-flight
	// lookup before releasing the first response.
	<-started
	time.Sleep(50 * time.Millisecond)
	close(release)
	for i := 0; i < 2; i++ {
		r := <-results
		if r.err != nil || len(r.entries) != 1 || r.source != ctSourceCRTSh {
			t.Errorf("result = %+v", r)
		}
	}
	if got := atomic.LoadInt32(&requests); got != 1 {
		t.Errorf("requests = %d, want 1 coalesced request", got)
	}
}
