// Package reporting renders scan results to JSON, JSONL, Markdown, HTML and
// terminal formats with evidence attached.
package reporting

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"

	"github.com/grubberdubber/dnsgod/internal/engine"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

// Summary aggregates finding counts.
type Summary struct {
	Total      int            `json:"total"`
	BySeverity map[string]int `json:"by_severity"`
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
	for _, f := range findings {
		bySev[string(f.Severity)]++
	}
	return Report{
		Tool:          tool,
		Version:       version,
		GeneratedAt:   time.Now().UTC(),
		Target:        res.Target,
		Profile:       res.Profile,
		Scope:         res.Scope,
		StartedAt:     res.StartedAt,
		FinishedAt:    res.FinishedAt,
		Summary:       Summary{Total: len(findings), BySeverity: bySev},
		Findings:      findings,
		ModuleResults: res.ModuleResults,
		Errors:        res.Errors,
	}
}

// Render serializes the report in the requested format.
func Render(r Report, format string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "json":
		return renderJSON(r)
	case "jsonl", "ndjson":
		return renderJSONL(r)
	case "md", "markdown":
		return renderMarkdown(r), nil
	case "html":
		return renderHTML(r)
	case "terminal", "text", "txt":
		return renderTerminal(r), nil
	default:
		return nil, fmt.Errorf("reporting: unsupported format %q (use json, jsonl, md, html, terminal)", format)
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
		fmt.Fprintf(&b, "- **ID:** `%s`\n- **Module:** `%s`\n- **Category:** %s\n- **Target:** %s\n", f.ID, f.Module, f.Category, f.Target)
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

func renderTerminal(r Report) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "DNSGod %s — target: %s — profile: %s\n", r.Version, r.Target.Domain, r.Profile)
	fmt.Fprintf(&b, "Scope: %s\n", r.Scope)
	fmt.Fprintf(&b, "Findings: %d\n\n", r.Summary.Total)
	if len(r.Findings) == 0 {
		b.WriteString("  No findings.\n")
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "  [%-8s] %-34s %s\n", strings.ToUpper(string(f.Severity)), f.Module, f.Title)
		if f.Status != "" {
			fmt.Fprintf(&b, "             status: %s\n", f.Status)
		}
	}
	if len(r.Errors) > 0 {
		b.WriteString("\nModule errors:\n")
		for _, e := range r.Errors {
			fmt.Fprintf(&b, "  - %s\n", e)
		}
	}
	return []byte(b.String())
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
  <span class="badge">{{.Severity}}</span> <strong>{{.Title}}</strong>
  <p class="meta"><code>{{.ID}}</code> · module <code>{{.Module}}</code> · {{.Category}} · target <code>{{.Target}}</code>{{if .Status}} · status <strong>{{.Status}}</strong>{{end}}</p>
  <p>{{.Description}}</p>
  {{if .Reproduction}}<p><strong>Reproduction:</strong> <code>{{.Reproduction}}</code></p>{{end}}
  {{if .References}}<p class="meta">References: {{range .References}}<code>{{.}}</code> {{end}}</p>{{end}}
  {{if .Evidence}}
  <table><tr><th>Query</th><th>Type</th><th>Response / Detail</th></tr>
  {{range .Evidence}}<tr><td><code>{{.Query}}</code></td><td>{{.Type}}</td><td>{{if .Response}}<code>{{.Response}}</code>{{end}}{{if .Detail}} {{.Detail}}{{end}}</td></tr>{{end}}
  </table>{{end}}
</div>
{{end}}

{{if .Errors}}<h2 class="errors">Module errors</h2><ul class="errors">{{range .Errors}}<li>{{.}}</li>{{end}}</ul>{{end}}
<footer>Generated by DNSGod at {{.GeneratedAt.Format "2006-01-02 15:04:05 MST"}}. For authorized testing only.</footer>
</main></body></html>
`))

func renderHTML(r Report) ([]byte, error) {
	var buf bytes.Buffer
	if err := htmlTmpl.Execute(&buf, r); err != nil {
		return nil, fmt.Errorf("reporting: render html: %w", err)
	}
	return buf.Bytes(), nil
}
