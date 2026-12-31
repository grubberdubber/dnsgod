package registrar

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func testCtx(t *testing.T) context.Context {
	t.Helper()
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
}

func hasFinding(rs models.Result, sub string, sev models.Severity) *models.Finding {
	for i := range rs.Findings {
		if strings.Contains(rs.Findings[i].Title, sub) && rs.Findings[i].Severity == sev {
			return &rs.Findings[i]
		}
	}
	return nil
}

func rdapBody(statuses []string, expiry time.Time) string {
	exp := expiry.UTC().Format(time.RFC3339)
	return fmt.Sprintf(`{
  "ldhName": "example.com",
  "status": [%s],
  "events": [
    {"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"},
    {"eventAction": "expiration", "eventDate": %q}
  ],
  "entities": [
    {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]]}
  ],
  "nameservers": [{"ldhName": "ns1.example.com"}],
  "secureDNS": {"delegationSigned": true}
}`, quoteList(statuses), exp)
}

func quoteList(items []string) string {
	quoted := make([]string, 0, len(items))
	for _, s := range items {
		quoted = append(quoted, fmt.Sprintf("%q", s))
	}
	return strings.Join(quoted, ",")
}

func TestRegistrarLockedHealthy(t *testing.T) {
	expiry := time.Now().UTC().AddDate(0, 0, 200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		fmt.Fprint(w, rdapBody([]string{"clientTransferProhibited", "clientDeleteProhibited"}, expiry))
	}))
	defer srv.Close()

	opts := models.Options{Extra: map[string]string{"rdap_url": srv.URL + "/domain/example.com"}}
	res, err := (&Module{}).Run(testCtx(t), models.Target{Domain: "example.com"}, opts)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("expected no findings for locked, long-lived domain, got %+v", res.Findings)
	}
	if res.Data["registrar"] != "Example Registrar Inc." {
		t.Errorf("registrar = %v", res.Data["registrar"])
	}
	ns, _ := res.Data["nameservers"].([]string)
	if len(ns) != 1 || ns[0] != "ns1.example.com" {
		t.Errorf("nameservers = %v", res.Data["nameservers"])
	}
}

func TestRegistrarExpiringUnlocked(t *testing.T) {
	expiry := time.Now().UTC().Add(10 * 24 * time.Hour)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, rdapBody([]string{"active", "pending transfer"}, expiry))
	}))
	defer srv.Close()

	opts := models.Options{Extra: map[string]string{"rdap_url": srv.URL + "/domain/example.com"}}
	res, err := (&Module{}).Run(testCtx(t), models.Target{Domain: "example.com"}, opts)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if f := hasFinding(res, "expires within 30 days", models.SeverityCritical); f == nil {
		t.Errorf("expected critical expiry finding, got %+v", res.Findings)
	}
	if f := hasFinding(res, "transfer lock not reported by RDAP", models.SeverityLow); f == nil {
		t.Errorf("expected low transfer lock recommendation, got %+v", res.Findings)
	} else if f.EffectiveClassification() != models.ClassificationRecommendation {
		t.Errorf("transfer lock classification = %s, want recommendation", f.EffectiveClassification())
	}
	if f := hasFinding(res, "pending or redemption", models.SeverityCritical); f == nil {
		t.Errorf("expected critical pending status finding, got %+v", res.Findings)
	}
	if f := hasFinding(res, "delete lock not reported by RDAP", models.SeverityLow); f == nil {
		t.Errorf("expected low delete lock finding, got %+v", res.Findings)
	}
}

func TestRegistrarExpiredAndHTTPError(t *testing.T) {
	expiry := time.Now().UTC().Add(-48 * time.Hour)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, rdapBody([]string{"clientTransferProhibited"}, expiry))
	}))
	defer srv.Close()
	opts := models.Options{Extra: map[string]string{"rdap_url": srv.URL + "/domain/example.com"}}
	res, err := (&Module{}).Run(testCtx(t), models.Target{Domain: "example.com"}, opts)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if f := hasFinding(res, "expired", models.SeverityCritical); f == nil {
		t.Errorf("expected critical expired finding, got %+v", res.Findings)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer bad.Close()
	opts = models.Options{Extra: map[string]string{"rdap_url": bad.URL + "/domain/example.com"}}
	if _, err := (&Module{}).Run(testCtx(t), models.Target{Domain: "example.com"}, opts); err == nil {
		t.Error("expected error for HTTP 404")
	}
}

func TestRegistrarRetriesTransientRDAPFailure(t *testing.T) {
	expiry := time.Now().UTC().AddDate(0, 0, 200)
	var requests int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&requests, 1) == 1 {
			http.Error(w, "temporary outage", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		fmt.Fprint(w, rdapBody([]string{"clientTransferProhibited", "clientDeleteProhibited"}, expiry))
	}))
	defer srv.Close()

	opts := models.Options{Extra: map[string]string{"rdap_url": srv.URL + "/domain/example.com"}}
	res, err := (&Module{}).Run(testCtx(t), models.Target{Domain: "example.com"}, opts)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got := atomic.LoadInt32(&requests); got != 2 {
		t.Errorf("requests = %d, want 2 (retry after 503)", got)
	}
	if res.Data["rdap_attempts"] != 2 {
		t.Errorf("rdap_attempts = %v, want 2", res.Data["rdap_attempts"])
	}
	if len(res.Findings) != 0 {
		t.Errorf("unexpected findings: %+v", res.Findings)
	}
}

func TestRegistrarSpacedRDAPStatusesAreRecognized(t *testing.T) {
	expiry := time.Now().UTC().AddDate(0, 0, 200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		fmt.Fprint(w, rdapBody([]string{
			"client delete prohibited", "client transfer prohibited", "client update prohibited",
			"server delete prohibited", "server transfer prohibited", "server update prohibited",
		}, expiry))
	}))
	defer srv.Close()

	opts := models.Options{Extra: map[string]string{"rdap_url": srv.URL + "/domain/example.com"}}
	res, err := (&Module{}).Run(testCtx(t), models.Target{Domain: "example.com"}, opts)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("spaced RDAP lock statuses must be recognized as locked, got %+v", res.Findings)
	}
	if res.Data["rdap_http_status"] != http.StatusOK {
		t.Errorf("rdap_http_status = %v, want 200", res.Data["rdap_http_status"])
	}
	if res.Data["transfer_locked"] != true {
		t.Errorf("transfer_locked = %v, want true", res.Data["transfer_locked"])
	}
	if res.Data["status_check"] != "evaluated" {
		t.Errorf("status_check = %v, want evaluated", res.Data["status_check"])
	}
}

func TestRegistrarEmptyStatusListDoesNotReportMissingLocks(t *testing.T) {
	expiry := time.Now().UTC().AddDate(0, 0, 200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		fmt.Fprint(w, rdapBody(nil, expiry))
	}))
	defer srv.Close()

	opts := models.Options{Extra: map[string]string{"rdap_url": srv.URL + "/domain/example.com"}}
	res, err := (&Module{}).Run(testCtx(t), models.Target{Domain: "example.com"}, opts)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("empty RDAP status list must not create lock findings, got %+v", res.Findings)
	}
	if got, _ := res.Data["status_check"].(string); got == "" {
		t.Errorf("expected status_check note for empty RDAP statuses, data=%v", res.Data)
	}
}

func TestRegistrarServerLockCoversClientLock(t *testing.T) {
	expiry := time.Now().UTC().AddDate(0, 0, 200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		fmt.Fprint(w, rdapBody([]string{"server transfer prohibited", "server delete prohibited"}, expiry))
	}))
	defer srv.Close()

	opts := models.Options{Extra: map[string]string{"rdap_url": srv.URL + "/domain/example.com"}}
	res, err := (&Module{}).Run(testCtx(t), models.Target{Domain: "example.com"}, opts)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("server locks must cover client locks, got %+v", res.Findings)
	}
}

func TestRegistrarSingleStatusDeleteLockIsCautiousObservation(t *testing.T) {
	expiry := time.Now().UTC().AddDate(0, 0, 200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		fmt.Fprint(w, rdapBody([]string{"client transfer prohibited"}, expiry))
	}))
	defer srv.Close()

	opts := models.Options{Extra: map[string]string{"rdap_url": srv.URL + "/domain/example.com"}}
	res, err := (&Module{}).Run(testCtx(t), models.Target{Domain: "example.com"}, opts)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	f := hasFinding(res, "delete lock not reported by RDAP", models.SeverityLow)
	if f == nil {
		t.Fatalf("expected low delete lock observation, got %+v", res.Findings)
	}
	if !strings.Contains(f.Description, "client transfer prohibited") || !strings.Contains(f.Description, "verify in the registrar") {
		t.Errorf("description should show observed statuses and caveat: %q", f.Description)
	}
	if f.Status != "observed" || f.Confidence != models.ConfidenceMedium {
		t.Errorf("status/confidence = %q/%q, want observed/medium", f.Status, f.Confidence)
	}
	if res.Data["delete_locked"] != false || res.Data["rdap_status_count"] != 1 {
		t.Errorf("data = %v", res.Data)
	}
}

func TestRegistrarFallsBackToIANABootstrapRDAP(t *testing.T) {
	expiry := time.Now().UTC().AddDate(0, 0, 200)
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/domain/example.com" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		fmt.Fprint(w, rdapBody([]string{"clientTransferProhibited", "clientDeleteProhibited"}, expiry))
	}))
	defer registry.Close()
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer primary.Close()
	bootstrap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"services": [][][]string{{{"com"}, {registry.URL + "/"}}},
		})
	}))
	defer bootstrap.Close()

	oldBase := defaultRDAPBase
	oldBootstrap := rdapBootstrapURL
	defaultRDAPBase = primary.URL + "/domain/"
	rdapBootstrapURL = bootstrap.URL
	t.Cleanup(func() { defaultRDAPBase = oldBase; rdapBootstrapURL = oldBootstrap })

	res, err := (&Module{}).Run(testCtx(t), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run with fallback: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("unexpected findings: %+v", res.Findings)
	}
	if res.Data["rdap_source"] != "iana-bootstrap" {
		t.Errorf("rdap_source = %v, want iana-bootstrap", res.Data["rdap_source"])
	}
	wantURL := registry.URL + "/domain/example.com"
	if res.Data["rdap_url"] != wantURL {
		t.Errorf("rdap_url = %v, want %s", res.Data["rdap_url"], wantURL)
	}
	if res.Data["rdap_primary_error"] == "" {
		t.Errorf("expected primary error recorded, data=%v", res.Data)
	}
}
