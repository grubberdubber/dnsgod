// Package passivesources implements enumeration.passive_sources: subdomain
// harvesting from multiple passive DNS/OSINT sources (HackerTarget, Anubis,
// URLScan, Wayback Machine, AlienVault OTX, and Chaos with an API key) with
// per-source fault isolation.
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
	return "Passive subdomain harvesting from multiple OSINT sources (HackerTarget, Anubis, URLScan, Wayback, OTX, Chaos) with per-source errors."
}

var (
	hackerTargetURL = "https://api.hackertarget.com/hostsearch/?q="
	anubisURL       = "https://jldc.me/anubis/subdomains/"
	urlscanURL      = "https://urlscan.io/api/v1/search/?size=1000&q=domain%3A"
	waybackURL      = "https://web.archive.org/cdx/search/cdx?output=json&fl=original&collapse=urlkey&limit=50000&url="
	otxURL          = "https://otx.alienvault.com/api/v1/indicators/domain/"
	chaosURL        = "https://dns.projectdiscovery.io/dns/"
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

	type fetcher struct {
		name    string
		url     string
		headers map[string]string
		parse   func(body []byte, domain string) ([]string, error)
	}
	fetchers := []fetcher{
		{"hackertarget", hackerTargetURL + url.QueryEscape(domain), nil, func(b []byte, _ string) ([]string, error) { return parseHackerTarget(b) }},
		{"anubis", anubisURL + url.QueryEscape(domain), nil, func(b []byte, _ string) ([]string, error) { return parseAnubis(b) }},
		{"urlscan", urlscanURL + url.QueryEscape(domain), nil, func(b []byte, _ string) ([]string, error) { return parseURLScan(b) }},
		{"wayback", waybackURL + url.QueryEscape("*."+domain), nil, parseWayback},
		{"otx", otxURL + url.QueryEscape(domain) + "/passive_dns", nil, parseOTX},
	}
	if key := strings.TrimSpace(opts.ExtraValue("otx_api_key", "")); key != "" {
		fetchers[4].headers = map[string]string{"X-OTX-API-KEY": key}
	}
	if key := strings.TrimSpace(opts.ExtraValue("chaos_api_key", "")); key != "" {
		fetchers = append(fetchers, fetcher{
			name:    "chaos",
			url:     chaosURL + url.QueryEscape(domain) + "/subdomains",
			headers: map[string]string{"Authorization": key},
			parse:   parseChaos,
		})
	}
	queriedSources := make([]string, 0, len(fetchers))
	for _, f := range fetchers {
		queriedSources = append(queriedSources, f.name)
	}
	results := make([]sourceResult, len(fetchers))
	var wg sync.WaitGroup
	for i, f := range fetchers {
		wg.Add(1)
		go func(i int, f fetcher) {
			defer wg.Done()
			hosts, err := fetchHosts(ctx, client, f.url, f.headers, func(b []byte) ([]string, error) { return f.parse(b, domain) })
			results[i] = sourceResult{name: f.name, hosts: hosts, err: err}
		}(i, f)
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
		"queried_sources": queriedSources,
	}
	res := utilities.Result(m.Name(), target, started, findings, data)
	res.Warnings = warnings
	return res, nil
}

func fetchHosts(ctx context.Context, client *http.Client, u string, headers map[string]string, parse func([]byte) ([]string, error)) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "DNSGod/1.0 (authorized reconnaissance)")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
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

func parseWayback(body []byte, _ string) ([]string, error) {
	var rows [][]string
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}
	out := []string{}
	for i, row := range rows {
		if i == 0 && len(row) > 0 && strings.EqualFold(row[0], "original") {
			continue // header row
		}
		for _, raw := range row {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			u, err := url.Parse(raw)
			if err != nil || u.Hostname() == "" {
				u, err = url.Parse("//" + raw)
				if err != nil || u.Hostname() == "" {
					continue
				}
			}
			out = append(out, u.Hostname())
		}
	}
	return out, nil
}

func parseOTX(body []byte, _ string) ([]string, error) {
	var doc struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}
	out := make([]string, 0, len(doc.PassiveDNS))
	for _, r := range doc.PassiveDNS {
		if r.Hostname != "" {
			out = append(out, r.Hostname)
		}
	}
	return out, nil
}

func parseChaos(body []byte, domain string) ([]string, error) {
	var doc struct {
		Subdomains []string `json:"subdomains"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}
	out := make([]string, 0, len(doc.Subdomains))
	for _, s := range doc.Subdomains {
		s = strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".")
		if s == "" {
			continue
		}
		if s == domain || strings.HasSuffix(s, "."+domain) {
			out = append(out, s)
		} else {
			out = append(out, s+"."+domain)
		}
	}
	return out, nil
}
