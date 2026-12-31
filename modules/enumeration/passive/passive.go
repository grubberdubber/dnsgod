// Package passive implements the enumeration.passive module: Certificate
// Transparency log mining via crt.sh with CertSpotter as fallback (read-only
// external sources).
package passive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements enumeration.passive.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "enumeration.passive" }
func (m *Module) Category() models.Category { return models.CategoryEnumeration }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierPassive }
func (m *Module) Description() string {
	return "Passive subdomain discovery from Certificate Transparency logs (crt.sh, CertSpotter fallback)."
}

// CTEntry is the subset of crt.sh JSON used by passive and certificates.
type CTEntry struct {
	CommonName string `json:"common_name"`
	NameValue  string `json:"name_value"`
	IssuerName string `json:"issuer_name"`
	NotAfter   string `json:"not_after"`
	Serial     string `json:"serial_number"`
}

const (
	ctSourceCRTSh       = "crt.sh"
	ctSourceCertSpotter = "certspotter"
)

var (
	crtBaseURL          = "https://crt.sh"
	certSpotterBaseURL  = "https://api.certspotter.com/v1/issuances"
	ctCacheMu           sync.Mutex
	ctCache             = map[string]ctCacheEntry{}
	ctInflight          = map[string]*ctCall{}
	ctCacheTTL          = 5 * time.Minute
	ctMaxAttempts       = 3
	certSpotterAttempts = 2
)

type ctCacheEntry struct {
	entries []CTEntry
	source  string
	at      time.Time
}

type ctCall struct {
	done    chan struct{}
	entries []CTEntry
	source  string
	err     error
}

// FetchCT downloads CT entries for domain, preferring crt.sh and falling back
// to CertSpotter when crt.sh fails.
func FetchCT(ctx context.Context, domain string, timeout time.Duration) ([]CTEntry, error) {
	entries, _, err := FetchCTWithSource(ctx, domain, timeout)
	return entries, err
}

// FetchCTWithSource is FetchCT plus the name of the source that answered.
// Successful responses are cached briefly and shared between modules, and
// concurrent lookups for the same domain are coalesced into one request.
// Transient crt.sh failures (network errors, HTTP 429 and 5xx) are retried
// with exponential backoff before trying CertSpotter.
func FetchCTWithSource(ctx context.Context, domain string, timeout time.Duration) ([]CTEntry, string, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	key := strings.ToLower(strings.TrimSpace(domain))
	ctCacheMu.Lock()
	if e, ok := ctCache[key]; ok && time.Since(e.at) < ctCacheTTL {
		entries := append([]CTEntry(nil), e.entries...)
		source := e.source
		ctCacheMu.Unlock()
		return entries, source, nil
	}
	if call := ctInflight[key]; call != nil {
		ctCacheMu.Unlock()
		select {
		case <-call.done:
			return append([]CTEntry(nil), call.entries...), call.source, call.err
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}
	call := &ctCall{done: make(chan struct{})}
	ctInflight[key] = call
	ctCacheMu.Unlock()

	entries, source, err := fetchCTNetwork(ctx, key, timeout)

	ctCacheMu.Lock()
	if err == nil {
		ctCache[key] = ctCacheEntry{entries: append([]CTEntry(nil), entries...), source: source, at: time.Now()}
	}
	call.entries, call.source, call.err = entries, source, err
	delete(ctInflight, key)
	close(call.done)
	ctCacheMu.Unlock()
	return entries, source, err
}

func fetchCTNetwork(ctx context.Context, key string, timeout time.Duration) ([]CTEntry, string, error) {
	endpoint := strings.TrimRight(crtBaseURL, "/") + "/?q=%25." + url.QueryEscape(key) + "&output=json"
	var crtErr error
	backoff := 300 * time.Millisecond
	for attempt := 1; attempt <= ctMaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		entries, retryable, err := fetchCTOnce(ctx, endpoint, timeout)
		if err == nil {
			return entries, ctSourceCRTSh, nil
		}
		crtErr = err
		if !retryable || attempt == ctMaxAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
	}

	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	entries, fbErr := fetchCertSpotter(ctx, key, timeout)
	if fbErr == nil {
		return entries, ctSourceCertSpotter, nil
	}
	if crtErr == nil {
		crtErr = errors.New("crt.sh returned no entries")
	}
	return nil, "", fmt.Errorf("CT lookup failed: crt.sh: %v; CertSpotter fallback: %w", crtErr, fbErr)
}

func fetchCertSpotter(ctx context.Context, domain string, timeout time.Duration) ([]CTEntry, error) {
	endpoint := strings.TrimRight(certSpotterBaseURL, "/") +
		"?domain=" + url.QueryEscape(domain) +
		"&include_subdomains=true&expand=dns_names&expand=issuer"
	res, err := utilities.HTTPGet(ctx, endpoint, utilities.HTTPOptions{
		Timeout:  timeout,
		Attempts: certSpotterAttempts,
		MaxBytes: 32 << 20,
		Headers:  map[string]string{"Accept": "application/json"},
	})
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("returned HTTP %d", res.StatusCode)
	}
	var raw []struct {
		ID       string   `json:"id"`
		DNSNames []string `json:"dns_names"`
		NotAfter string   `json:"not_after"`
		Issuer   *struct {
			Name string `json:"name"`
		} `json:"issuer"`
	}
	if err := json.Unmarshal(res.Body, &raw); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}
	entries := make([]CTEntry, 0, len(raw))
	for _, r := range raw {
		common := ""
		if len(r.DNSNames) > 0 {
			common = r.DNSNames[0]
		}
		issuer := ""
		if r.Issuer != nil {
			issuer = r.Issuer.Name
		}
		entries = append(entries, CTEntry{
			CommonName: common,
			NameValue:  strings.Join(r.DNSNames, "\n"),
			IssuerName: issuer,
			NotAfter:   r.NotAfter,
			Serial:     r.ID,
		})
	}
	return entries, nil
}

func fetchCTOnce(ctx context.Context, endpoint string, timeout time.Duration) ([]CTEntry, bool, error) {
	res, err := utilities.HTTPGet(ctx, endpoint, utilities.HTTPOptions{
		Timeout:  timeout,
		Attempts: 1, // FetchCT owns the outer retry/backoff and cache loop.
		MaxBytes: 32 << 20,
		Headers:  map[string]string{"Accept": "application/json"},
	})
	if err != nil {
		retryable := ctx.Err() == nil || errors.Is(err, context.DeadlineExceeded)
		return nil, retryable, fmt.Errorf("passive: crt.sh request failed: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		retryable := res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500
		return nil, retryable, fmt.Errorf("passive: crt.sh returned HTTP %d", res.StatusCode)
	}
	var entries []CTEntry
	if err := json.Unmarshal(res.Body, &entries); err != nil {
		return nil, true, fmt.Errorf("passive: decode crt.sh JSON: %w", err)
	}
	return entries, false, nil
}

// SubdomainsFromCT extracts unique in-scope hostnames from CT entries.
func SubdomainsFromCT(domain string, entries []CTEntry) []string {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		for _, raw := range strings.Split(e.NameValue+"\n"+e.CommonName, "\n") {
			name := strings.TrimSpace(strings.ToLower(raw))
			name = strings.TrimPrefix(name, "*.")
			name = strings.TrimSuffix(name, ".")
			if name == "" || strings.Contains(name, " ") {
				continue
			}
			if name != domain && !strings.HasSuffix(name, "."+domain) {
				continue
			}
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Run executes passive CT enumeration.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("enumeration.passive: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	entries, source, err := FetchCTWithSource(ctx, domain, opts.TimeoutOrDefault()*3)
	if err != nil {
		return models.Result{}, fmt.Errorf("enumeration.passive: %w", err)
	}
	names := SubdomainsFromCT(domain, entries)
	findings := []models.Finding{}
	if len(names) > 0 {
		sample := names
		if len(sample) > 10 {
			sample = sample[:10]
		}
		query := "crt.sh ?q=%." + domain
		if source == ctSourceCertSpotter {
			query = "certspotter domain=" + domain
		}
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Passive subdomains discovered via CT logs",
			fmt.Sprintf("%d unique hostname(s) were found in Certificate Transparency logs (%s). Full list in result data.", len(names), source)).
			WithEvidence(utilities.EvidenceDetail(query, "CT", "sample hostnames", strings.Join(sample, ", "))).
			WithClassification(models.ClassificationInventory).WithAssetType("domain").
			WithTag("subdomain", "passive", "ct"))
	}

	data := map[string]any{
		"subdomains":      names,
		"ct_entries":      len(entries),
		"source":          source,
		"hostnames_found": len(names),
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
