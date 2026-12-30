// Package passive implements the enumeration.passive module: Certificate
// Transparency log mining via crt.sh (read-only external source).
package passive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	return "Passive subdomain discovery from Certificate Transparency logs (crt.sh)."
}

// CTEntry is the subset of crt.sh JSON used by passive and certificates.
type CTEntry struct {
	CommonName string `json:"common_name"`
	NameValue  string `json:"name_value"`
	IssuerName string `json:"issuer_name"`
	NotAfter   string `json:"not_after"`
	Serial     string `json:"serial_number"`
}

var (
	crtBaseURL    = "https://crt.sh"
	ctCacheMu     sync.Mutex
	ctCache       = map[string]ctCacheEntry{}
	ctCacheTTL    = 5 * time.Minute
	ctMaxAttempts = 3
)

type ctCacheEntry struct {
	entries []CTEntry
	at      time.Time
}

// FetchCT downloads CT entries for domain from crt.sh. Successful responses
// are cached briefly and shared between modules; transient failures (network
// errors, HTTP 429 and 5xx) are retried with exponential backoff.
func FetchCT(ctx context.Context, domain string, timeout time.Duration) ([]CTEntry, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	key := strings.ToLower(strings.TrimSpace(domain))
	ctCacheMu.Lock()
	if e, ok := ctCache[key]; ok && time.Since(e.at) < ctCacheTTL {
		entries := append([]CTEntry(nil), e.entries...)
		ctCacheMu.Unlock()
		return entries, nil
	}
	ctCacheMu.Unlock()

	endpoint := strings.TrimRight(crtBaseURL, "/") + "/?q=%25." + url.QueryEscape(key) + "&output=json"
	var lastErr error
	backoff := 300 * time.Millisecond
	for attempt := 1; attempt <= ctMaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, retryable, err := fetchCTOnce(ctx, endpoint, timeout)
		if err == nil {
			ctCacheMu.Lock()
			ctCache[key] = ctCacheEntry{entries: append([]CTEntry(nil), entries...), at: time.Now()}
			ctCacheMu.Unlock()
			return entries, nil
		}
		lastErr = err
		if !retryable || attempt == ctMaxAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
	}
	return nil, lastErr
}

func fetchCTOnce(ctx context.Context, endpoint string, timeout time.Duration) ([]CTEntry, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, false, fmt.Errorf("passive: build request: %w", err)
	}
	req.Header.Set("User-Agent", "DNSGod/1.0 (authorized reconnaissance)")
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		retryable := ctx.Err() == nil || errors.Is(err, context.DeadlineExceeded)
		return nil, retryable, fmt.Errorf("passive: crt.sh request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return nil, retryable, fmt.Errorf("passive: crt.sh returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, true, fmt.Errorf("passive: read crt.sh body: %w", err)
	}
	var entries []CTEntry
	if err := json.Unmarshal(body, &entries); err != nil {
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

	entries, err := FetchCT(ctx, domain, opts.TimeoutOrDefault()*3)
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
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Passive subdomains discovered via CT logs",
			fmt.Sprintf("%d unique hostname(s) were found in Certificate Transparency logs. Full list in result data.", len(names))).
			WithEvidence(utilities.EvidenceDetail("crt.sh ?q=%."+domain, "CT", "sample hostnames", strings.Join(sample, ", "))).
			WithTag("subdomain", "passive", "ct"))
		for _, name := range names {
			if name == domain {
				continue
			}
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, name,
				"Subdomain discovered from CT logs",
				"Certificate Transparency logs contain "+name+".").
				WithEvidence(utilities.EvidenceDetail("crt.sh", "CT", "hostname", name)).
				WithTag("subdomain", "passive"))
		}
	}

	data := map[string]any{
		"subdomains":      names,
		"ct_entries":      len(entries),
		"source":          "crt.sh",
		"hostnames_found": len(names),
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
