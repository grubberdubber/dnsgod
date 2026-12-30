// Package reporting renders scan results to JSON, JSONL, Markdown, HTML and
// terminal formats with evidence attached.
package reporting

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/grubberdubber/dnsgod/internal/engine"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

// Summary aggregates finding counts.
type Summary struct {
	Total        int            `json:"total"`
	BySeverity   map[string]int `json:"by_severity"`
	ByStatus     map[string]int `json:"by_status,omitempty"`
	Occurrences  int            `json:"occurrences"`
	UniqueAssets int            `json:"unique_assets"`
}

// Report is the portable output document.
type Report struct {
	Tool          string           `json:"tool"`
	Version       string           `json:"version"`
	GeneratedAt   time.Time        `json:"generated_at"`
	Target        models.Target    `json:"target"`
	Profile       string           `json:"profile"`
	Scope         string           `json:"scope"`
	StartedAt     time.Time        `json:"started_at"`
	FinishedAt    time.Time        `json:"finished_at"`
	Summary       Summary          `json:"summary"`
	Findings      []models.Finding `json:"findings"`
	ModuleResults []models.Result  `json:"module_results,omitempty"`
	Errors        []string         `json:"errors,omitempty"`
}

// Build creates a Report from an engine ScanResult.
func Build(res engine.ScanResult, tool, version string) Report {
	findings := res.Findings
	if findings == nil {
		findings = []models.Finding{}
	}
	bySev := map[string]int{}
	byStatus := map[string]int{}
	assets := map[string]struct{}{}
	occurrences := 0
	for _, f := range findings {
		bySev[string(f.Severity)]++
		if f.Status != "" {
			byStatus[f.Status]++
		}
		occ := f.Occurrences
		if occ < 1 {
			occ = 1
		}
		occurrences += occ
		asset := f.AffectedAsset
		if asset == "" {
			asset = f.Target
		}
		if asset != "" {
			assets[asset] = struct{}{}
		}
	}
	return Report{
		Tool:        tool,
		Version:     version,
		GeneratedAt: time.Now().UTC(),
		Target:      res.Target,
		Profile:     res.Profile,
		Scope:       res.Scope,
		StartedAt:   res.StartedAt,
		FinishedAt:  res.FinishedAt,
		Summary: Summary{
			Total:        len(findings),
			BySeverity:   bySev,
			ByStatus:     byStatus,
			Occurrences:  occurrences,
			UniqueAssets: len(assets),
		},
		Findings:      findings,
		ModuleResults: res.ModuleResults,
		Errors:        res.Errors,
	}
}

// RenderOptions controls optional terminal rendering behaviour.
type RenderOptions struct {
	// Color enables ANSI colour codes in terminal output.
	Color bool
	// Quiet prints only finding lines (no header, summary or errors banner).
	Quiet bool
	// DisplayMinSeverity filters only what the terminal shows. The report and
	// its summary are not changed.
	DisplayMinSeverity string
	// MaxFindings limits how many finding lines (or groups) the terminal
	// shows. 0 means no limit. The report is never truncated.
	MaxFindings int
	// GroupBy groups terminal findings: "" or "none" (flat), "type" or "severity".
	GroupBy string
	// ShowEvidence prints a short evidence line under each finding.
	ShowEvidence bool
}

// Render serializes the report in the requested format without terminal colours.
func Render(r Report, format string) ([]byte, error) {
	return RenderWithOptions(r, format, RenderOptions{})
}

// RenderWithOptions serializes the report in the requested format.
func RenderWithOptions(r Report, format string, opts RenderOptions) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "json":
		return renderJSON(r)
	case "jsonl", "ndjson":
		return renderJSONL(r)
	case "md", "markdown":
		return renderMarkdown(r), nil
	case "html":
		return renderHTML(r)
	case "sarif":
		return renderSARIF(r)
	case "csv":
		return renderCSV(r)
	case "terminal", "text", "txt":
		return []byte(renderTerminal(r, opts)), nil
	default:
		return nil, fmt.Errorf("reporting: unsupported format %q (use json, jsonl, md, html, sarif, csv, terminal)", format)
	}
}

func renderJSON(r Report) ([]byte, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("reporting: marshal json: %w", err)
	}
	return append(b, '\n'), nil
}

func renderJSONL(r Report) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	meta := map[string]any{
		"type":         "scan",
		"tool":         r.Tool,
		"version":      r.Version,
		"target":       r.Target,
		"profile":      r.Profile,
		"scope":        r.Scope,
		"generated_at": r.GeneratedAt,
		"summary":      r.Summary,
	}
	if err := enc.Encode(meta); err != nil {
		return nil, err
	}
	for _, f := range r.Findings {
		line := struct {
			Type string `json:"type"`
			models.Finding
		}{Type: "finding", Finding: f}
		if err := enc.Encode(line); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

func renderMarkdown(r Report) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# DNSGod Report — %s\n\n", r.Target.Domain)
	fmt.Fprintf(&b, "- **Tool:** %s %s\n", r.Tool, r.Version)
	fmt.Fprintf(&b, "- **Profile:** %s\n", r.Profile)
	fmt.Fprintf(&b, "- **Scope:** %s\n", r.Scope)
	fmt.Fprintf(&b, "- **Started:** %s\n", r.StartedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Finished:** %s\n", r.FinishedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Findings:** %d\n\n", r.Summary.Total)
	if len(r.Summary.BySeverity) > 0 {
		b.WriteString("## Severity summary\n\n| Severity | Count |\n| --- | --- |\n")
		sevs := make([]string, 0, len(r.Summary.BySeverity))
		for s := range r.Summary.BySeverity {
			sevs = append(sevs, s)
		}
		sort.Strings(sevs)
		for _, s := range sevs {
			fmt.Fprintf(&b, "| %s | %d |\n", s, r.Summary.BySeverity[s])
		}
		b.WriteString("\n")
	}
	b.WriteString("## Findings\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("_No findings._\n")
	}
	for i, f := range r.Findings {
		fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(string(f.Severity)), f.Title)
		fmt.Fprintf(&b, "- **ID:** `%s`\n- **Module:** `%s`\n- **Category:** %s\n- **Classification:** %s\n- **Target:** %s\n", f.ID, f.Module, f.Category, f.EffectiveClassification(), f.Target)
		if f.AffectedAsset != "" && f.AffectedAsset != f.Target {
			fmt.Fprintf(&b, "- **Affected asset:** %s\n", f.AffectedAsset)
		}
		if f.AssetType != "" {
			fmt.Fprintf(&b, "- **Asset type:** %s\n", f.AssetType)
		}
		if f.RecordType != "" {
			fmt.Fprintf(&b, "- **Record type:** %s\n", f.RecordType)
		}
		if len(f.Sources) > 1 {
			fmt.Fprintf(&b, "- **Sources:** %s\n", strings.Join(f.Sources, ", "))
		}
		if f.Confidence != "" {
			fmt.Fprintf(&b, "- **Confidence:** %s\n", f.Confidence)
		}
		if f.Occurrences > 1 {
			fmt.Fprintf(&b, "- **Occurrences:** %d\n", f.Occurrences)
		}
		if f.Remediation != "" {
			fmt.Fprintf(&b, "- **Remediation:** %s\n", f.Remediation)
		}
		if f.Status != "" {
			fmt.Fprintf(&b, "- **Status:** %s\n", f.Status)
		}
		if len(f.References) > 0 {
			fmt.Fprintf(&b, "- **References:** %s\n", strings.Join(f.References, ", "))
		}
		fmt.Fprintf(&b, "\n%s\n\n", f.Description)
		if f.Reproduction != "" {
			fmt.Fprintf(&b, "**Reproduction:**\n\n```text\n%s\n```\n\n", f.Reproduction)
		}
		if len(f.Evidence) > 0 {
			b.WriteString("**Evidence:**\n\n")
			for _, ev := range f.Evidence {
				fmt.Fprintf(&b, "- Query: `%s` (%s)\n", ev.Query, ev.Type)
				if ev.Response != "" {
					fmt.Fprintf(&b, "  Response: `%s`\n", strings.ReplaceAll(ev.Response, "`", "'"))
				}
				if ev.Detail != "" {
					fmt.Fprintf(&b, "  Detail: %s\n", ev.Detail)
				}
			}
			b.WriteString("\n")
		}
	}
	if len(r.Errors) > 0 {
		b.WriteString("## Module errors\n\n")
		for _, e := range r.Errors {
			fmt.Fprintf(&b, "- %s\n", e)
		}
	}
	return []byte(b.String())
}

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
)

func severityColor(s models.Severity) string {
	switch s {
	case models.SeverityCritical:
		return "\x1b[1;31m"
	case models.SeverityHigh:
		return ansiRed
	case models.SeverityMedium:
		return ansiYellow
	case models.SeverityLow:
		return ansiCyan
	default:
		return ansiDim
	}
}

func paint(s, code string, enabled bool) string {
	if !enabled || code == "" {
		return s
	}
	return code + s + ansiReset
}

func findingAsset(f models.Finding) string {
	if f.AffectedAsset != "" {
		return f.AffectedAsset
	}
	if f.Target != "" {
		return f.Target
	}
	return "-"
}

func evidenceSummary(f models.Finding) string {
	parts := make([]string, 0, 3)
	for i, e := range f.Evidence {
		if i >= 3 {
			break
		}
		seg := e.Type
		if e.Query != "" {
			seg += " q=" + e.Query
		}
		if e.Response != "" {
			seg += " r=" + e.Response
		}
		seg = sanitizeInline(seg)
		if len(seg) > 140 {
			seg = seg[:140] + "..."
		}
		parts = append(parts, seg)
	}
	return strings.Join(parts, " | ")
}

func renderFindingLine(b *strings.Builder, f models.Finding, color bool, indent string, showEvidence bool) {
	sev := fmt.Sprintf("[%s]", strings.ToUpper(string(f.Severity)))
	status := strings.ToUpper(f.Status)
	if status == "" {
		status = "UNSPECIFIED"
	}
	fmt.Fprintf(b, "%s%s [%s] %s | %s | %s\n",
		indent,
		paint(sev, severityColor(f.Severity), color),
		status,
		sanitizeInline(f.Module),
		sanitizeInline(findingAsset(f)),
		sanitizeInline(f.Title),
	)
	meta := make([]string, 0, 6)
	if f.AssetType != "" {
		meta = append(meta, "asset_type: "+sanitizeInline(f.AssetType))
	}
	if f.RecordType != "" {
		meta = append(meta, "record: "+sanitizeInline(f.RecordType))
	}
	if f.Confidence != "" {
		meta = append(meta, "confidence: "+string(f.Confidence))
	}
	if f.Occurrences > 1 {
		meta = append(meta, fmt.Sprintf("occurrences: %d", f.Occurrences))
	}
	if len(f.Sources) > 1 {
		meta = append(meta, "sources: "+sanitizeInline(strings.Join(f.Sources, ", ")))
	}
	if len(meta) > 0 {
		fmt.Fprintf(b, "%s  %s\n", indent, paint(strings.Join(meta, " \u00b7 "), ansiDim, color))
	}
	if showEvidence {
		if ev := evidenceSummary(f); ev != "" {
			fmt.Fprintf(b, "%s  %s\n", indent, paint("evidence: "+ev, ansiDim, color))
		}
	}
}

func renderTerminal(r Report, opts RenderOptions) string {
	color := opts.Color
	var b strings.Builder
	if !opts.Quiet {
		header := fmt.Sprintf("DNSGod %s \u2014 target: %s \u2014 profile: %s", r.Version, r.Target.Domain, r.Profile)
		fmt.Fprintf(&b, "%s\n", paint(header, ansiBold, color))
		line := "Scope: " + r.Scope
		if !r.FinishedAt.IsZero() && !r.StartedAt.IsZero() {
			if d := r.FinishedAt.Sub(r.StartedAt); d > 0 {
				line += " \u00b7 Duration: " + d.Round(time.Millisecond).String()
			}
		}
		fmt.Fprintf(&b, "%s\n", line)
		stats := fmt.Sprintf("Findings: %d", r.Summary.Total)
		if len(r.ModuleResults) > 0 {
			failed := 0
			for _, m := range r.ModuleResults {
				if m.Err != "" {
					failed++
				}
			}
			stats += fmt.Sprintf(" \u00b7 Modules: %d/%d", len(r.ModuleResults)-failed, len(r.ModuleResults))
		}
		if len(r.Errors) > 0 {
			stats += fmt.Sprintf(" \u00b7 Errors: %d", len(r.Errors))
		}
		fmt.Fprintf(&b, "%s\n\n", stats)
	}

	// Display filter applies to the terminal only; summary counts stay full.
	minRank := 0
	if opts.DisplayMinSeverity != "" {
		if sev, ok := models.ParseSeverity(opts.DisplayMinSeverity); ok {
			minRank = models.SeverityRank(sev)
		}
	}
	shown := make([]models.Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if minRank > 0 && models.SeverityRank(f.Severity) < minRank {
			continue
		}
		shown = append(shown, f)
	}

	mode := strings.ToLower(strings.TrimSpace(opts.GroupBy))
	switch mode {
	case "type":
		renderGroupedByType(&b, shown, opts, color)
	case "severity":
		renderGroupedBySeverity(&b, shown, opts, color)
	default:
		if len(shown) == 0 && !opts.Quiet && len(r.Findings) > 0 {
			b.WriteString("  No findings match the display filter.\n")
		} else if len(r.Findings) == 0 && !opts.Quiet {
			b.WriteString("  No findings.\n")
		}
		limit := opts.MaxFindings
		visible := shown
		hidden := 0
		if limit > 0 && len(shown) > limit {
			visible = shown[:limit]
			hidden = len(shown) - limit
		}
		if opts.Quiet {
			for _, f := range visible {
				renderFindingLine(&b, f, color, "  ", opts.ShowEvidence)
			}
		} else {
			sections := []struct {
				title string
				match func(models.Classification) bool
			}{
				{"SECURITY FINDINGS", func(c models.Classification) bool { return c == models.ClassificationSecurity }},
				{"RECOMMENDATIONS", func(c models.Classification) bool { return c == models.ClassificationRecommendation }},
				{"OBSERVATIONS & INVENTORY", func(c models.Classification) bool {
					return c == models.ClassificationObservation || c == models.ClassificationInventory
				}},
			}
			for _, sec := range sections {
				var list []models.Finding
				for _, f := range visible {
					if sec.match(f.EffectiveClassification()) {
						list = append(list, f)
					}
				}
				if len(list) == 0 {
					continue
				}
				fmt.Fprintf(&b, "%s\n", paint(fmt.Sprintf("%s (%d)", sec.title, len(list)), ansiBold, color))
				for _, f := range list {
					renderFindingLine(&b, f, color, "  ", opts.ShowEvidence)
				}
				b.WriteString("\n")
			}
		}
		if hidden > 0 {
			fmt.Fprintf(&b, "  %s\n", paint(fmt.Sprintf("... %d more findings not shown on console (report keeps all %d)", hidden, len(r.Findings)), ansiDim, color))
		}
	}

	if len(r.Errors) > 0 {
		b.WriteString("\nExecution warnings:\n")
		for _, e := range r.Errors {
			fmt.Fprintf(&b, "  - %s\n", paint(sanitizeInline(e), ansiRed, color))
		}
	}
	if !opts.Quiet {
		order := []models.Severity{models.SeverityCritical, models.SeverityHigh, models.SeverityMedium, models.SeverityLow, models.SeverityInfo}
		parts := make([]string, 0, len(order))
		for _, s := range order {
			if n := r.Summary.BySeverity[string(s)]; n > 0 {
				parts = append(parts, paint(fmt.Sprintf("%s %d", s, n), severityColor(s), color))
			}
		}
		summary := "none"
		if len(parts) > 0 {
			summary = strings.Join(parts, " \u00b7 ")
		}
		fmt.Fprintf(&b, "\nSummary: %s\n", summary)
		sec := 0
		rec := 0
		obs := 0
		for _, f := range r.Findings {
			switch f.EffectiveClassification() {
			case models.ClassificationSecurity:
				sec++
			case models.ClassificationRecommendation:
				rec++
			default:
				obs++
			}
		}
		fmt.Fprintf(&b, "Breakdown: security %d \u00b7 recommendations %d \u00b7 observations/inventory %d\n", sec, rec, obs)
		if len(r.Summary.ByStatus) > 0 {
			vparts := make([]string, 0, 4)
			for _, st := range []string{"verified", "potential", "observed", "inconclusive"} {
				if n := r.Summary.ByStatus[st]; n > 0 {
					vparts = append(vparts, fmt.Sprintf("%s %d", st, n))
				}
			}
			if len(vparts) > 0 {
				fmt.Fprintf(&b, "Verification: %s\n", strings.Join(vparts, " \u00b7 "))
			}
		}
		if r.Summary.Occurrences > 0 || r.Summary.UniqueAssets > 0 {
			assetWord := "assets"
			if r.Summary.UniqueAssets == 1 {
				assetWord = "asset"
			}
			fmt.Fprintf(&b, "Totals: %d unique findings \u00b7 %d occurrences \u00b7 %d unique %s\n",
				r.Summary.Total, r.Summary.Occurrences, r.Summary.UniqueAssets, assetWord)
		}
	}
	return b.String()
}

func renderGroupedBySeverity(b *strings.Builder, findings []models.Finding, opts RenderOptions, color bool) {
	order := []models.Severity{models.SeverityCritical, models.SeverityHigh, models.SeverityMedium, models.SeverityLow, models.SeverityInfo}
	groups := map[models.Severity][]models.Finding{}
	for _, f := range findings {
		groups[f.Severity] = append(groups[f.Severity], f)
	}
	remaining := opts.MaxFindings
	hidden := 0
	for _, sev := range order {
		list := groups[sev]
		if len(list) == 0 {
			continue
		}
		if remaining == 0 && opts.MaxFindings > 0 {
			hidden += len(list)
			continue
		}
		limit := len(list)
		if opts.MaxFindings > 0 && remaining < limit {
			limit = remaining
		}
		fmt.Fprintf(b, "  %s (%d)\n", paint(fmt.Sprintf("[%s]", strings.ToUpper(string(sev))), severityColor(sev), color), len(list))
		for _, f := range list[:limit] {
			renderFindingLine(b, f, color, "    ", opts.ShowEvidence)
		}
		if limit < len(list) {
			hidden += len(list) - limit
		}
		if opts.MaxFindings > 0 {
			remaining -= limit
		}
	}
	if hidden > 0 {
		fmt.Fprintf(b, "  %s\n", paint(fmt.Sprintf("... %d more findings not shown on console", hidden), ansiDim, color))
	}
}

type terminalGroup struct {
	key         string
	module      string
	title       string
	severity    models.Severity
	status      string
	assets      []string
	seenAsset   map[string]bool
	sources     []string
	assetTypes  []string
	recordTypes []string
	occurrences int
	evidence    string
}

func renderGroupedByType(b *strings.Builder, findings []models.Finding, opts RenderOptions, color bool) {
	groups := map[string]*terminalGroup{}
	keys := make([]string, 0)
	for _, f := range findings {
		key := strings.ToLower(f.Module + "|" + f.Title)
		g, ok := groups[key]
		if !ok {
			g = &terminalGroup{
				key: key, module: f.Module, title: f.Title, severity: f.Severity,
				status: f.Status, seenAsset: map[string]bool{},
			}
			if opts.ShowEvidence {
				g.evidence = evidenceSummary(f)
			}
			groups[key] = g
			keys = append(keys, key)
		}
		if models.SeverityRank(f.Severity) > models.SeverityRank(g.severity) {
			g.severity = f.Severity
		}
		if g.status == "" && f.Status != "" {
			g.status = f.Status
		}
		occ := f.Occurrences
		if occ < 1 {
			occ = 1
		}
		g.occurrences += occ
		for _, src := range f.Sources {
			if src != "" && !containsString(g.sources, src) {
				g.sources = append(g.sources, src)
			}
		}
		if f.AssetType != "" && !containsString(g.assetTypes, f.AssetType) {
			g.assetTypes = append(g.assetTypes, f.AssetType)
		}
		if f.RecordType != "" && !containsString(g.recordTypes, f.RecordType) {
			g.recordTypes = append(g.recordTypes, f.RecordType)
		}
		asset := findingAsset(f)
		if !g.seenAsset[asset] {
			g.seenAsset[asset] = true
			g.assets = append(g.assets, asset)
		}
	}
	sort.SliceStable(keys, func(i, j int) bool {
		a, c := groups[keys[i]], groups[keys[j]]
		ra, rc := models.SeverityRank(a.severity), models.SeverityRank(c.severity)
		if ra != rc {
			return ra > rc
		}
		if a.module != c.module {
			return a.module < c.module
		}
		return a.title < c.title
	})
	limit := opts.MaxFindings
	if limit <= 0 || limit > len(keys) {
		limit = len(keys)
	}
	for _, k := range keys[:limit] {
		g := groups[k]
		status := strings.ToUpper(g.status)
		if status == "" {
			status = "UNSPECIFIED"
		}
		fmt.Fprintf(b, "  %s [%s] %s \u2014 %s\n",
			paint(fmt.Sprintf("[%s]", strings.ToUpper(string(g.severity))), severityColor(g.severity), color),
			status, sanitizeInline(g.module), sanitizeInline(g.title))
		extraMeta := fmt.Sprintf("Affected assets: %d \u00b7 occurrences: %d", len(g.assets), g.occurrences)
		if len(g.assetTypes) > 0 {
			extraMeta += " \u00b7 asset_type: " + strings.Join(g.assetTypes, ", ")
		}
		if len(g.recordTypes) > 0 {
			extraMeta += " \u00b7 record: " + strings.Join(g.recordTypes, ", ")
		}
		if len(g.sources) > 1 {
			extraMeta += " \u00b7 sources: " + strings.Join(g.sources, ", ")
		}
		fmt.Fprintf(b, "    %s\n", paint(extraMeta, ansiDim, color))
		if len(g.assets) > 0 {
			ex := g.assets
			extra := 0
			if len(ex) > 3 {
				extra = len(ex) - 3
				ex = ex[:3]
			}
			line := "Examples: " + strings.Join(ex, ", ")
			if extra > 0 {
				line += fmt.Sprintf(" (+%d additional)", extra)
			}
			fmt.Fprintf(b, "    %s\n", paint(line, ansiDim, color))
		}
		if opts.ShowEvidence && g.evidence != "" {
			fmt.Fprintf(b, "    %s\n", paint("evidence: "+g.evidence, ansiDim, color))
		}
	}
	if limit < len(keys) {
		fmt.Fprintf(b, "  %s\n", paint(fmt.Sprintf("... %d more groups not shown on console", len(keys)-limit), ansiDim, color))
	}
}

var htmlTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>DNSGod Report — {{.Target.Domain}}</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#0f172a;color:#e2e8f0;}
main{max-width:1000px;margin:0 auto;padding:2rem;}
h1{font-size:1.6rem;} h2{font-size:1.2rem;margin-top:2rem;}
.meta{color:#94a3b8;font-size:.9rem;}
.cards{display:flex;flex-wrap:wrap;gap:.75rem;margin:1.25rem 0;}
.card{background:#1e293b;border-radius:8px;padding:.75rem 1rem;min-width:110px;}
.card .num{font-size:1.5rem;font-weight:700;} .card .lbl{color:#94a3b8;font-size:.8rem;text-transform:uppercase;}
.finding{background:#1e293b;border-left:4px solid #64748b;border-radius:6px;padding:1rem 1.25rem;margin-bottom:1rem;}
.finding.critical{border-color:#dc2626;} .finding.high{border-color:#f97316;} .finding.medium{border-color:#eab308;}
.finding.low{border-color:#38bdf8;} .finding.info{border-color:#64748b;}
.badge{display:inline-block;font-size:.75rem;font-weight:700;text-transform:uppercase;padding:.15rem .5rem;border-radius:4px;background:#334155;}
.finding.critical .badge{background:#dc2626;} .finding.high .badge{background:#f97316;color:#0f172a;}
.finding.medium .badge{background:#eab308;color:#0f172a;} .finding.low .badge{background:#38bdf8;color:#0f172a;}
code{background:#0f172a;padding:.1rem .35rem;border-radius:4px;font-size:.85em;word-break:break-all;}
table{border-collapse:collapse;width:100%;margin-top:.5rem;font-size:.85rem;} td,th{border:1px solid #334155;padding:.4rem;text-align:left;vertical-align:top;}
.errors{color:#fca5a5;} footer{margin-top:2rem;color:#64748b;font-size:.8rem;}
</style>
</head>
<body><main>
<h1>DNSGod Report — {{.Target.Domain}}</h1>
<p class="meta">Tool {{.Tool}} {{.Version}} · Profile {{.Profile}} · Scope {{.Scope}}<br>
Started {{.StartedAt.Format "2006-01-02 15:04:05 MST"}} · Finished {{.FinishedAt.Format "2006-01-02 15:04:05 MST"}}</p>

<div class="cards">
  <div class="card"><div class="num">{{.Summary.Total}}</div><div class="lbl">Findings</div></div>
  {{range $sev, $count := .Summary.BySeverity}}<div class="card"><div class="num">{{$count}}</div><div class="lbl">{{$sev}}</div></div>{{end}}
</div>

<h2>Findings</h2>
{{if not .Findings}}<p>No findings.</p>{{end}}
{{range .Findings}}
<div class="finding {{.Severity}}">
  <span class="badge">{{.Severity}}</span> <span class="badge">{{.EffectiveClassification}}</span> <strong>{{.Title}}</strong>
  <p class="meta"><code>{{.ID}}</code> · module <code>{{.Module}}</code> · {{.Category}} · target <code>{{.Target}}</code>{{if .AffectedAsset}} · asset <code>{{.AffectedAsset}}</code>{{end}}{{if .AssetType}} · asset type {{.AssetType}}{{end}}{{if .RecordType}} · record {{.RecordType}}{{end}}{{if .Confidence}} · confidence <strong>{{.Confidence}}</strong>{{end}}{{if .Status}} · status <strong>{{.Status}}</strong>{{end}}{{if gt .Occurrences 1}} · occurrences <strong>{{.Occurrences}}</strong>{{end}}{{if gt (len .Sources) 1}} · sources {{range $i, $s := .Sources}}{{if $i}}, {{end}}<code>{{$s}}</code>{{end}}{{end}}</p>
  <p>{{.Description}}</p>
  {{if .Reproduction}}<p><strong>Reproduction:</strong> <code>{{.Reproduction}}</code></p>{{end}}
  {{if .References}}<p class="meta">References: {{range .References}}<code>{{.}}</code> {{end}}</p>{{end}}
  {{if .Evidence}}
  <table><tr><th>Query</th><th>Type</th><th>Response / Detail</th></tr>
  {{range .Evidence}}<tr><td><code>{{.Query}}</code></td><td>{{.Type}}</td><td>{{if .Response}}<code>{{.Response}}</code>{{end}}{{if .Detail}} {{.Detail}}{{end}}</td></tr>{{end}}
  </table>{{end}}
</div>
{{end}}

{{if .Errors}}<h2 class="errors">Execution warnings</h2><ul class="errors">{{range .Errors}}<li>{{.}}</li>{{end}}</ul>{{end}}
<footer>Generated by DNSGod at {{.GeneratedAt.Format "2006-01-02 15:04:05 MST"}}. For authorized testing only.</footer>
</main></body></html>
`))

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

// Validate checks a Report for required fields and returns human-readable
// problems; an empty slice means the report is well-formed.
func Validate(r Report) []string {
	var problems []string
	if strings.TrimSpace(r.Tool) == "" {
		problems = append(problems, "tool is empty")
	}
	if strings.TrimSpace(r.Version) == "" {
		problems = append(problems, "version is empty")
	}
	if r.StartedAt.IsZero() {
		problems = append(problems, "started_at is missing")
	}
	for i, f := range r.Findings {
		if f.ID == "" {
			problems = append(problems, fmt.Sprintf("findings[%d]: id is empty", i))
		}
		if f.Title == "" {
			problems = append(problems, fmt.Sprintf("findings[%d]: title is empty", i))
		}
		if f.Severity == "" {
			problems = append(problems, fmt.Sprintf("findings[%d]: severity is empty", i))
		}
		if f.Module == "" {
			problems = append(problems, fmt.Sprintf("findings[%d]: module is empty", i))
		}
		if f.Timestamp.IsZero() {
			problems = append(problems, fmt.Sprintf("findings[%d]: timestamp is missing", i))
		}
	}
	return problems
}

func renderSARIF(r Report) ([]byte, error) {
	seen := map[string]bool{}
	var rules []sarifRule
	results := make([]sarifResult, 0, len(r.Findings))
	for _, f := range r.Findings {
		if !seen[f.ID] {
			seen[f.ID] = true
			rule := sarifRule{
				ID:               f.ID,
				Name:             f.Title,
				ShortDescription: sarifText{Text: f.Title},
				FullDescription:  sarifText{Text: f.Description},
				Properties: map[string]any{
					"severity": f.Severity,
					"category": f.Category,
					"module":   f.Module,
					"tags":     f.Tags,
				},
			}
			if len(f.References) > 0 {
				rule.HelpURI = f.References[0]
			}
			rules = append(rules, rule)
		}
		results = append(results, sarifResult{
			RuleID:  f.ID,
			Level:   sarifLevel(f.Severity),
			Message: sarifText{Text: f.Title + ": " + f.Description},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{
				ArtifactLocation: sarifArtifact{URI: f.Target},
			}}},
			Properties: map[string]any{
				"severity":       f.Severity,
				"confidence":     f.Confidence,
				"module":         f.Module,
				"status":         f.Status,
				"occurrences":    f.Occurrences,
				"affected_asset": f.AffectedAsset,
				"evidence":       f.Evidence,
			},
		})
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           r.Tool,
				Version:        r.Version,
				InformationURI: "https://github.com/grubberdubber/dnsgod",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	b, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("reporting: marshal sarif: %w", err)
	}
	return append(b, '\n'), nil
}

func sarifLevel(s models.Severity) string {
	switch s {
	case models.SeverityCritical, models.SeverityHigh:
		return "error"
	case models.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// sanitizeInline removes control characters (including ANSI escape) from
// untrusted text before it is printed to a terminal or text report.
func sanitizeInline(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r == '\r' || r == 0x1b || r == 0x7f || r < 0x20 || unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// csvSafe neutralizes spreadsheet formula injection in CSV cells.
func csvSafe(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func renderCSV(r Report) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	header := []string{"id", "severity", "confidence", "status", "module", "category", "target", "affected_asset", "occurrences", "title", "description", "evidence", "remediation", "references", "timestamp"}
	if err := w.Write(header); err != nil {
		return nil, err
	}
	for _, f := range r.Findings {
		ev := make([]string, 0, len(f.Evidence))
		for _, e := range f.Evidence {
			ev = append(ev, strings.TrimSpace(e.Query+" "+e.Type+" "+e.Response+" "+e.Detail))
		}
		asset := f.AffectedAsset
		if asset == "" {
			asset = f.Target
		}
		row := []string{
			f.ID,
			string(f.Severity),
			string(f.Confidence),
			f.Status,
			f.Module,
			string(f.Category),
			f.Target,
			asset,
			fmt.Sprintf("%d", f.Occurrences),
			csvSafe(sanitizeInline(f.Title)),
			csvSafe(sanitizeInline(f.Description)),
			csvSafe(strings.Join(ev, "; ")),
			csvSafe(f.Remediation),
			csvSafe(strings.Join(f.References, "; ")),
			f.Timestamp.Format(time.RFC3339),
		}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func renderHTML(r Report) ([]byte, error) {
	var buf bytes.Buffer
	if err := htmlTmpl.Execute(&buf, r); err != nil {
		return nil, fmt.Errorf("reporting: render html: %w", err)
	}
	return buf.Bytes(), nil
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
