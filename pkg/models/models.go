// Package models defines the shared data model for DNSGod modules, results
// and findings.
package models

import (
	"net"
	"strings"
	"time"
)

// Category identifies a module family.
type Category string

const (
	CategoryEnumeration  Category = "enumeration"
	CategoryProtocol     Category = "protocol"
	CategoryAssessment   Category = "assessment"
	CategoryAttacks      Category = "attacks"
	CategoryIntelligence Category = "intelligence"
)

// Mode separates assessment workflows from controlled-attack workflows.
type Mode string

const (
	ModeAssessment       Mode = "assessment"
	ModeControlledAttack Mode = "controlled_attack"
)

// Tier describes how intrusive a module is.
type Tier string

const (
	TierPassive Tier = "passive"
	TierActive  Tier = "active"
	TierDeep    Tier = "deep"
	TierAttack  Tier = "attack"
)

// Severity is the classification of a finding.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// ParseSeverity parses a severity name or common abbreviation.
func ParseSeverity(s string) (Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "crit":
		return SeverityCritical, true
	case "high":
		return SeverityHigh, true
	case "medium", "med":
		return SeverityMedium, true
	case "low":
		return SeverityLow, true
	case "info", "informational", "information":
		return SeverityInfo, true
	}
	return "", false
}

// Classification separates security findings from recommendations,
// informational observations and asset inventory.
type Classification string

const (
	ClassificationSecurity       Classification = "security"
	ClassificationRecommendation Classification = "recommendation"
	ClassificationObservation    Classification = "observation"
	ClassificationInventory      Classification = "inventory"
)

// EffectiveClassification returns the explicit classification or a default
// derived from severity: info findings are observations, the rest security.
func (f Finding) EffectiveClassification() Classification {
	if f.Classification != "" {
		return f.Classification
	}
	if f.Severity == SeverityInfo {
		return ClassificationObservation
	}
	return ClassificationSecurity
}

// Confidence expresses how certain DNSGod is about a finding.
type Confidence string

const (
	ConfidenceLow    Confidence = "low"
	ConfidenceMedium Confidence = "medium"
	ConfidenceHigh   Confidence = "high"
)

// VerificationStatus describes how strongly a finding's condition was
// confirmed. It is kept separate from severity (potential impact) and
// confidence (certainty in the observation).
type VerificationStatus string

const (
	StatusObserved      VerificationStatus = "observed"
	StatusPotential     VerificationStatus = "potential"
	StatusVerified      VerificationStatus = "verified"
	StatusInconclusive  VerificationStatus = "inconclusive"
	StatusNotApplicable VerificationStatus = "not_applicable"
	// Legacy alias kept for backwards-compatible reports.
	StatusNotVulnerable VerificationStatus = "not vulnerable"
)

// NormalizeStatus returns the canonical lowercase form of a verification
// status, accepting common spelling variants (for example NOT_APPLICABLE).
func NormalizeStatus(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", "_")
	s = strings.Join(strings.Fields(s), " ")
	switch s {
	case "not applicable", "not_applicable", "n/a", "na":
		return string(StatusNotApplicable)
	case "not vulnerable", "not_vulnerable":
		return string(StatusNotVulnerable)
	default:
		return s
	}
}

// ValidStatus reports whether s is a recognized verification status.
func ValidStatus(s string) bool {
	switch NormalizeStatus(s) {
	case string(StatusObserved), string(StatusPotential), string(StatusVerified),
		string(StatusInconclusive), string(StatusNotApplicable), string(StatusNotVulnerable):
		return true
	default:
		return false
	}
}

// SeverityRank returns a numeric rank for ordering.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// Target is the navigation scope passed to a module.
type Target struct {
	Domain    string   `json:"domain,omitempty"`
	IPs       []string `json:"ips,omitempty"`
	CIDRs     []string `json:"cidrs,omitempty"`
	Resolvers []string `json:"resolvers,omitempty"`
}

// Options are per-run tuning parameters supplied by the operator.
type Options struct {
	Resolvers     []string          `json:"resolvers,omitempty"`
	Wordlist      []string          `json:"-"`
	Timeout       time.Duration     `json:"timeout,omitempty"`
	ModuleTimeout time.Duration     `json:"module_timeout,omitempty"`
	Rate          float64           `json:"rate,omitempty"`
	Concurrency   int               `json:"concurrency,omitempty"`
	Profile       string            `json:"profile,omitempty"`
	Depth         int               `json:"depth,omitempty"`
	MinSeverity   string            `json:"min_severity,omitempty"`
	Extra         map[string]string `json:"extra,omitempty"`
}

// TimeoutOrDefault returns the configured timeout or a sane default.
func (o Options) TimeoutOrDefault() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return 5 * time.Second
}

// ConcurrencyOrDefault returns the configured concurrency or 10.
func (o Options) ConcurrencyOrDefault() int {
	if o.Concurrency > 0 {
		return o.Concurrency
	}
	return 10
}

// ExtraValue returns the value for key in Extra, or def when absent.
func (o Options) ExtraValue(key, def string) string {
	if o.Extra == nil {
		return def
	}
	if v, ok := o.Extra[key]; ok && v != "" {
		return v
	}
	return def
}

// Evidence is reproducible technical proof attached to a finding.
type Evidence struct {
	Query      string    `json:"query,omitempty"`
	Type       string    `json:"type,omitempty"`
	Response   string    `json:"response,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
}

// Finding is a single security-relevant observation.
type Finding struct {
	ID             string         `json:"id"`
	Fingerprint    string         `json:"fingerprint,omitempty"`
	Title          string         `json:"title"`
	Module         string         `json:"module"`
	Category       Category       `json:"category"`
	Severity       Severity       `json:"severity"`
	Description    string         `json:"description"`
	Impact         string         `json:"impact,omitempty"`
	Target         string         `json:"target"`
	AffectedAsset  string         `json:"affected_asset,omitempty"`
	AssetType      string         `json:"asset_type,omitempty"`
	RecordType     string         `json:"record_type,omitempty"`
	Classification Classification `json:"classification,omitempty"`
	Sources        []string       `json:"sources,omitempty"`
	Confidence     Confidence     `json:"confidence,omitempty"`
	Occurrences    int            `json:"occurrences,omitempty"`
	Remediation    string         `json:"remediation,omitempty"`
	Status         string         `json:"status,omitempty"`
	Evidence       []Evidence     `json:"evidence,omitempty"`
	References     []string       `json:"references,omitempty"`
	Reproduction   string         `json:"reproduction,omitempty"`
	Tags           []string       `json:"tags,omitempty"`
	Timestamp      time.Time      `json:"timestamp"`
	FirstSeen      time.Time      `json:"first_seen,omitzero"`
	LastSeen       time.Time      `json:"last_seen,omitzero"`
}

// CanonicalFingerprint returns the stable identity key for a finding title and
// affected asset. It is intentionally independent of the originating module so
// equivalent findings from different modules deduplicate together.
func CanonicalFingerprint(title, asset string) string {
	title = strings.Join(strings.Fields(strings.ToLower(title)), " ")
	asset = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(asset)), ".")
	return title + "|" + asset
}

// Canonicalize fills derived identity/asset/timestamp fields. It is safe to
// call on every finding before aggregation or reporting.
func (f Finding) Canonicalize() Finding {
	if f.Timestamp.IsZero() {
		f.Timestamp = time.Now().UTC()
	} else {
		f.Timestamp = f.Timestamp.UTC()
	}
	if f.AffectedAsset == "" {
		f.AffectedAsset = f.Target
	}
	if f.AssetType == "" {
		if net.ParseIP(f.AffectedAsset) != nil {
			f.AssetType = "ip"
		} else {
			f.AssetType = "domain"
		}
	}
	if len(f.Sources) == 0 && f.Module != "" {
		f.Sources = []string{f.Module}
	}
	if f.Status != "" {
		f.Status = NormalizeStatus(f.Status)
	}
	if f.Occurrences <= 0 {
		f.Occurrences = 1
	}
	f.Fingerprint = CanonicalFingerprint(f.Title, f.AffectedAsset)
	first, last := f.FirstSeen, f.LastSeen
	if first.IsZero() {
		first = f.Timestamp
	}
	if last.IsZero() {
		last = f.Timestamp
	}
	for _, ev := range f.Evidence {
		if ev.ObservedAt.IsZero() {
			continue
		}
		at := ev.ObservedAt.UTC()
		if at.Before(first) {
			first = at
		}
		if at.After(last) {
			last = at
		}
	}
	if last.Before(first) {
		last = first
	}
	f.FirstSeen = first.UTC()
	f.LastSeen = last.UTC()
	return f
}

// NewFinding builds a finding with a deterministic slug identifier and
// canonical identity fields.
func NewFinding(module string, cat Category, sev Severity, target, title, desc string) Finding {
	now := time.Now().UTC()
	return Finding{
		ID:          module + "-" + slug(title),
		Fingerprint: CanonicalFingerprint(title, target),
		Title:       title,
		Module:      module,
		Category:    cat,
		Severity:    sev,
		Description: desc,
		Target:      target,
		Timestamp:   now,
		FirstSeen:   now,
		LastSeen:    now,
	}
}

// WithImpact sets the business/technical impact statement.
func (f Finding) WithImpact(impact string) Finding {
	f.Impact = impact
	return f
}

// WithEvidence appends evidence to a finding.
func (f Finding) WithEvidence(ev ...Evidence) Finding {
	for i := range ev {
		if ev[i].ObservedAt.IsZero() {
			ev[i].ObservedAt = time.Now().UTC()
		}
	}
	f.Evidence = append(f.Evidence, ev...)
	return f
}

// WithReference appends references (CWE, CVE, ATT&CK, RFC) to a finding.
func (f Finding) WithReference(refs ...string) Finding {
	f.References = append(f.References, refs...)
	return f
}

// WithTag appends tags to a finding.
func (f Finding) WithTag(tags ...string) Finding {
	f.Tags = append(f.Tags, tags...)
	return f
}

// WithStatus sets the verification status (e.g. observed, potential, verified,
// inconclusive, not_applicable).
func (f Finding) WithStatus(status string) Finding {
	f.Status = NormalizeStatus(status)
	return f
}

// WithOccurrences sets the number of observations merged into the finding.
func (f Finding) WithOccurrences(n int) Finding {
	f.Occurrences = n
	return f
}

// WithConfidence sets the confidence of the finding.
func (f Finding) WithConfidence(c Confidence) Finding {
	f.Confidence = c
	return f
}

// WithAsset sets the affected asset (defaults to Target when omitted).
func (f Finding) WithAsset(asset string) Finding {
	f.AffectedAsset = asset
	if f.Fingerprint != "" || asset != "" {
		f.Fingerprint = CanonicalFingerprint(f.Title, asset)
	}
	return f
}

// WithClassification sets the result classification (security, recommendation,
// observation or inventory).
func (f Finding) WithClassification(c Classification) Finding {
	f.Classification = c
	return f
}

// WithAssetType sets the affected asset type (domain, subdomain, ip,
// nameserver, mail, service, infrastructure, registrar, record).
func (f Finding) WithAssetType(t string) Finding {
	f.AssetType = t
	return f
}

// WithRecordType sets the DNS record type related to the finding, when any.
func (f Finding) WithRecordType(t string) Finding {
	f.RecordType = t
	return f
}

// WithRemediation sets the recommended fix or hardening action.
func (f Finding) WithRemediation(text string) Finding {
	f.Remediation = text
	return f
}

// Result is the output of one module execution.
type Result struct {
	Module     string         `json:"module"`
	Target     Target         `json:"target"`
	Findings   []Finding      `json:"findings"`
	Data       map[string]any `json:"data,omitempty"`
	Warnings   []string       `json:"warnings,omitempty"`
	StartedAt  time.Time      `json:"started_at"`
	FinishedAt time.Time      `json:"finished_at"`
	Duration   time.Duration  `json:"duration_ns"`
	Err        string         `json:"error,omitempty"`
}

func slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			prevDash = false
		case r == '_' || r == '-' || r == ' ' || r == '/' || r == '.':
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "finding"
	}
	if len(out) > 64 {
		out = strings.Trim(out[:64], "-")
	}
	return out
}
