package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/grubberdubber/dnsgod/internal/registry"
)

func TestAPIKeyProtectsV1ButNotHealth(t *testing.T) {
	reg, err := registry.New()
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	h := New(reg, "test", WithAPIKey("secret123")).Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("health = %d, want 200", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("API responses must set X-Content-Type-Options: nosniff")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/modules", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("modules without key = %d, want 401", rec.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/modules", nil)
	req.Header.Set("Authorization", "Bearer secret123")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("modules with bearer key = %d, want 200", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/modules", nil)
	req.Header.Set("X-API-Key", "wrong")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("modules with wrong key = %d, want 401", rec.Code)
	}
}

func TestScanContentType(t *testing.T) {
	cases := map[string]string{
		"csv":      "text/csv; charset=utf-8",
		"html":     "text/html; charset=utf-8",
		"md":       "text/markdown; charset=utf-8",
		"sarif":    "application/sarif+json",
		"jsonl":    "application/x-ndjson",
		"terminal": "text/plain; charset=utf-8",
		"json":     "application/json",
		"":         "application/json",
	}
	for format, want := range cases {
		if got := scanContentType(format); got != want {
			t.Errorf("scanContentType(%q) = %q, want %q", format, got, want)
		}
	}
}
