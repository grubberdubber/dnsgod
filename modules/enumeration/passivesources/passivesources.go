// Package passivesources implements enumeration.passive_sources: subdomain
// harvesting from multiple free passive DNS/OSINT sources (HackerTarget,
// Anubis, URLScan) with per-source fault isolation.
package passivesources

import (
	"context"
	"encoding/json"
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

// Module implements enumeration.passive_sources.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "enumeration.passive_sources" }
func (m *Module) Category() models.Category { return models.CategoryEnumeration }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierPassive }
func (m *Module) Description() string {
	return "Passive subdomain harvesting from multiple OSINT sources (HackerTarget, Anubis, URLScan) with per-source errors."
}

var (
	hackerTargetURL = "https://api.hackertarget.com/hostsearch/?q="
	anubisURL       = "https://jldc.me/anubis/subdomains/"
	urlscanURL      = "https://urlscan.io/api/v1/search/?size=1000&q=domain%3A"
)

type sourceResult struct {
	name  string
	hosts []string
	err   error
}

func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("enumeration.passive_sources: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}
	timeout := opts.TimeoutOrDefault()
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	client := &http.Client{Timeout: timeout * 2}

	fetchers := []struct {
		name  string
		url   string
		parse func([]byte) ([]string, error)
	}{
		{"hackertarget", hackerTargetURL + url.QueryEscape(domain), parseHackerTarget},
		{"anubis", anubisURL + url.QueryEscape(domain), parseAnubis},
		{"urlscan", urlscanURL + url.QueryEscape(domain), parseURLScan},
	}
	results := make([]sourceResult, len(fetchers))
	var wg sync.WaitGroup
	for i, f := range fetchers {
		wg.Add(1)
		go func(i int, name, u string, parse func([]byte) ([]string, error)) {
			defer wg.Done()
			hosts, err := fetchHosts(ctx, client, u, parse)
			results[i] = sourceResult{name: name, hosts: hosts, err: err}
		}(i, f.name, f.url, f.parse)
	}
	wg.Wait()

	perSource := map[string][]string{}
	sourceErrors := map[string]string{}
	warnings := []string{}
	all := map[string]bool{}
	for _, r := range results {
		if r.err != nil {
			sourceErrors[r.name] = r.err.Error()
			warnings = append(warnings, fmt.Sprintf("%s: %s source failed: %v", m.Name(), r.name, r.err))
			continue
		}
		clean := []string{}
		for _, h := range r.hosts {
			h = normalizeHost(domain, h)
			if h == "" {
				continue
			}
			if !all[h] {
				all[h] = true
			}
			clean = append(clean, h)
		}
		clean = utilities.UniqueStrings(clean)
		sort.Strings(clean)
		perSource[r.name] = clean
	}
	names := make([]string, 0, len(all))
	for h := range all {
		names = append(names, h)
	}
	sort.Strings(names)

	findings := []models.Finding{}
	if len(names) > 0 {
		sample := names
		if len(sample) > 10 {
			sample = sample[:10]
		}
		sourceNames := make([]string, 0, len(perSource))
		for s := range perSource {
			sourceNames = append(sourceNames, s)
		}
		sort.Strings(sourceNames)
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"Passive subdomains harvested from OSINT sources",
			fmt.Sprintf("%d unique hostname(s) found across %d source(s). Full list in result data. Sample: %s.", len(names), len(sourceNames), strings.Join(sample, ", "))).
			WithEvidence(utilities.EvidenceDetail("passive_sources", "OSINT", "sources", strings.Join(sourceNames, ", "))).
			WithTag("subdomain", "passive", "osint").
			WithClassification(models.ClassificationInventory).WithAssetType("domain"))
	}
	data := map[string]any{
		"subdomains":      names,
		"hostnames_found": len(names),
		"by_source":       perSource,
		"source_errors":   sourceErrors,
		"queried_sources": []string{"hackertarget", "anubis", "urlscan"},
	}
	res := utilities.Result(m.Name(), target, started, findings, data)
	res.Warnings = warnings
	return res, nil
}

func fetchHosts(ctx context.Context, client *http.Client, u string, parse func([]byte) ([]string, error)) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "DNSGod/1.0 (authorized reconnaissance)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	return parse(body)
}

func parseHackerTarget(body []byte) ([]string, error) {
	text := strings.TrimSpace(string(body))
	if text == "" {
		return nil, nil
	}
	if strings.Contains(strings.ToLower(text), "api count exceeded") || strings.Contains(strings.ToLower(text), "error") {
		// The API returns plain-text errors with HTTP 200 in some cases.
		if !strings.Contains(text, ",") {
			return nil, fmt.Errorf("provider response: %s", text)
		}
	}
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		host := strings.SplitN(line, ",", 2)[0]
		out = append(out, host)
	}
	return out, nil
}

func parseAnubis(body []byte) ([]string, error) {
	var list []string
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}
	return list, nil
}

func parseURLScan(body []byte) ([]string, error) {
	var doc struct {
		Results []struct {
			Page struct {
				Domain string `json:"domain"`
			} `json:"page"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}
	out := make([]string, 0, len(doc.Results))
	for _, r := range doc.Results {
		if r.Page.Domain != "" {
			out = append(out, r.Page.Domain)
		}
	}
	return out, nil
}

func normalizeHost(domain, raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	h = strings.TrimPrefix(h, "*.")
	h = strings.TrimSuffix(h, ".")
	if h == "" || strings.ContainsAny(h, " /\\") {
		return ""
	}
	if h != domain && !strings.HasSuffix(h, "."+domain) {
		return ""
	}
	return h
}
