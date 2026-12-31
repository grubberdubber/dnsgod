// Package spf_chain implements assessment.spf_chain: recursive SPF include and
// redirect tracing within scope, DNS lookup count, loops and missing SPF targets.
package spf_chain

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements assessment.spf_chain.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.spf_chain" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Recursive SPF trace: follows include/redirect targets inside scope, counts RFC 7208 DNS lookups, detects loops, missing SPF records and excessive depth."
}

const maxSPFDepth = 10

type traceState struct {
	lookups    int
	includes   []map[string]any
	missing    []string
	outOfScope []string
	loops      []string
	tooDeep    []string
}

// Run traces the SPF policy of the domain.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.spf_chain: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	records, qerr := spfRecords(ctx, deps, domain)
	if qerr != nil {
		return models.Result{}, fmt.Errorf("assessment.spf_chain: TXT query failed: %w", qerr)
	}
	if len(records) == 0 {
		return utilities.Result(m.Name(), target, started, []models.Finding{
			models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
				"SPF trace skipped: no SPF record",
				fmt.Sprintf("%s publishes no v=spf1 TXT record to trace.", domain)).
				WithTag("email", "spf", "skipped"),
		}, map[string]any{"skipped": "no SPF record"}), nil
	}

	findings := []models.Finding{}
	if len(records) > 1 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"Multiple SPF records cause a permerror",
			fmt.Sprintf("%d SPF records exist at %s. RFC 7208 requires exactly one SPF record per domain.", len(records), domain)).
			WithEvidence(utilities.Evidence(domain, "TXT", strings.Join(records, " | "))).
			WithReference("RFC 7208").WithTag("email", "spf"))
	}

	st := &traceState{}
	st.walk(ctx, deps, domain, records[0], nil, 0)

	for _, loop := range utilities.UniqueStrings(st.loops) {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"SPF include/redirect loop detected",
			fmt.Sprintf("The SPF policy contains a circular reference: %s. Receivers that evaluate the chain can hit permerror or timeout.", loop)).
			WithEvidence(utilities.Evidence(domain, "SPF", loop)).
			WithReference("RFC 7208").WithTag("email", "spf", "loop"))
	}
	for _, missing := range utilities.UniqueStrings(st.missing) {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"SPF include/redirect target has no SPF record",
			fmt.Sprintf("SPF target %s is referenced by the policy of %s but publishes no v=spf1 TXT record. This produces a permerror when evaluated.", missing, domain)).
			WithEvidence(utilities.Evidence(missing, "TXT", "no v=spf1 record")).
			WithReference("RFC 7208").WithTag("email", "spf"))
	}
	for _, deep := range utilities.UniqueStrings(st.tooDeep) {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"SPF include chain depth limit exceeded",
			fmt.Sprintf("SPF evaluation of %s exceeded the depth limit of %d nested include/redirect targets. Deep chains are hard to audit and often violate the DNS lookup limit.", deep, maxSPFDepth)).
			WithEvidence(utilities.Evidence(domain, "SPF", deep)).
			WithReference("RFC 7208").WithTag("email", "spf"))
	}
	if st.lookups > 10 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"SPF DNS lookup limit exceeded (recursive count)",
			fmt.Sprintf("The traced SPF policy of %s performs %d DNS-lookup mechanisms across includes/redirects (a, mx, ptr, exists, include, redirect). RFC 7208 allows at most 10; receivers return permerror above the limit.", domain, st.lookups)).
			WithEvidence(utilities.Evidence(domain, "SPF", fmt.Sprintf("recursive lookups=%d", st.lookups))).
			WithReference("RFC 7208").WithTag("email", "spf"))
	}

	findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
		"SPF policy traced",
		fmt.Sprintf("SPF trace of %s: %d DNS lookup mechanism(s), %d include/redirect target(s) examined, %d out-of-scope target(s) not expanded.", domain, st.lookups, len(st.includes), len(utilities.UniqueStrings(st.outOfScope)))).
		WithEvidence(utilities.Evidence(domain, "TXT", records[0])).
		WithReference("RFC 7208").WithTag("email", "spf").
		WithClassification(models.ClassificationObservation))

	data := map[string]any{
		"spf":           records[0],
		"records":       len(records),
		"lookup_count":  st.lookups,
		"includes":      st.includes,
		"loops":         utilities.UniqueStrings(st.loops),
		"missing":       utilities.UniqueStrings(st.missing),
		"outside_scope": utilities.UniqueStrings(st.outOfScope),
		"too_deep":      utilities.UniqueStrings(st.tooDeep),
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func spfRecords(ctx context.Context, deps core.Deps, name string) ([]string, error) {
	ans, err := deps.Resolver.Query(ctx, name, dns.TypeTXT)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, rr := range ans {
		t, ok := rr.(*dns.TXT)
		if !ok {
			continue
		}
		v := strings.TrimSpace(strings.Join(t.Txt, ""))
		if strings.HasPrefix(strings.ToLower(v), "v=spf1") {
			out = append(out, v)
		}
	}
	return out, nil
}

func (s *traceState) walk(ctx context.Context, deps core.Deps, name, record string, path []string, depth int) {
	if depth > maxSPFDepth {
		s.tooDeep = append(s.tooDeep, name)
		return
	}
	for _, p := range path {
		if p == name {
			s.loops = append(s.loops, strings.Join(append(path, name), " -> "))
			return
		}
	}
	nextPath := append(append([]string(nil), path...), name)
	s.includes = append(s.includes, map[string]any{"name": name, "depth": depth, "record": record})

	fields := strings.Fields(record)
	for _, raw := range fields[1:] {
		tok := raw
		if len(tok) > 0 && strings.ContainsRune("+-~?", rune(tok[0])) {
			tok = tok[1:]
		}
		lower := strings.ToLower(tok)
		if strings.HasPrefix(lower, "exp=") {
			continue
		}
		if strings.HasPrefix(lower, "redirect=") {
			dest := normalizeName(raw[len(raw)-len(tok)+len("redirect="):])
			s.lookups++
			if dest == "" {
				continue
			}
			s.follow(ctx, deps, dest, nextPath, depth)
			continue
		}
		switch {
		case lower == "a" || strings.HasPrefix(lower, "a:") || strings.HasPrefix(lower, "a/"):
			s.lookups++
		case lower == "mx" || strings.HasPrefix(lower, "mx:") || strings.HasPrefix(lower, "mx/"):
			s.lookups++
		case lower == "ptr" || strings.HasPrefix(lower, "ptr:"):
			s.lookups++
		case strings.HasPrefix(lower, "exists:"):
			s.lookups++
		case strings.HasPrefix(lower, "include:"):
			dest := normalizeName(tok[len("include:"):])
			s.lookups++
			if dest == "" {
				continue
			}
			s.follow(ctx, deps, dest, nextPath, depth)
		}
	}
}

func (s *traceState) follow(ctx context.Context, deps core.Deps, dest string, path []string, depth int) {
	for _, p := range path {
		if p == dest {
			s.loops = append(s.loops, strings.Join(append(path, dest), " -> "))
			return
		}
	}
	if err := deps.Guard.ValidateDomain(dest); err != nil {
		s.outOfScope = append(s.outOfScope, dest)
		return
	}
	records, err := spfRecords(ctx, deps, dest)
	if err != nil {
		s.missing = append(s.missing, dest)
		return
	}
	if len(records) == 0 {
		s.missing = append(s.missing, dest)
		return
	}
	s.walk(ctx, deps, dest, records[0], path, depth+1)
}

func normalizeName(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.IndexAny(v, "/"); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSuffix(strings.ToLower(v), ".")
}
