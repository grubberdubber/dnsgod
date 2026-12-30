// Package utilities contains small helpers shared by modules.
package utilities

import (
	"encoding/json"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/pkg/models"
)

// Result builds a module Result with timestamps filled in.
func Result(module string, target models.Target, started time.Time, findings []models.Finding, data map[string]any) models.Result {
	now := time.Now().UTC()
	if findings == nil {
		findings = []models.Finding{}
	}
	for i := range findings {
		if findings[i].AffectedAsset == "" {
			if findings[i].Target != "" {
				findings[i].AffectedAsset = findings[i].Target
			} else if target.Domain != "" {
				findings[i].AffectedAsset = target.Domain
			}
		}
		if findings[i].AssetType == "" {
			if net.ParseIP(findings[i].AffectedAsset) != nil {
				findings[i].AssetType = "ip"
			} else {
				findings[i].AssetType = "domain"
			}
		}
		if len(findings[i].Sources) == 0 && findings[i].Module != "" {
			findings[i].Sources = []string{findings[i].Module}
		}
	}
	return models.Result{
		Module:     module,
		Target:     target,
		Findings:   findings,
		Data:       data,
		StartedAt:  started.UTC(),
		FinishedAt: now,
		Duration:   now.Sub(started.UTC()),
	}
}

// Evidence builds an evidence entry with the current timestamp.
func Evidence(query, qtype string, response any) models.Evidence {
	return models.Evidence{
		Query:      query,
		Type:       qtype,
		Response:   Stringify(response),
		ObservedAt: time.Now().UTC(),
	}
}

// EvidenceDetail builds an evidence entry from a free-form detail string.
func EvidenceDetail(query, qtype, detail string, response any) models.Evidence {
	return models.Evidence{
		Query:      query,
		Type:       qtype,
		Detail:     detail,
		Response:   Stringify(response),
		ObservedAt: time.Now().UTC(),
	}
}

// Stringify renders an arbitrary value into a compact human-readable string.
func Stringify(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case []dns.RR:
		parts := make([]string, 0, len(t))
		for _, rr := range t {
			parts = append(parts, rr.String())
		}
		return strings.Join(parts, " | ")
	case []string:
		return strings.Join(t, ", ")
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		return string(b)
	}
}

// RRsString renders DNS resource records as a single line.
func RRsString(rrs []dns.RR) string {
	parts := make([]string, 0, len(rrs))
	for _, rr := range rrs {
		parts = append(parts, rr.String())
	}
	return strings.Join(parts, " | ")
}

// UniqueStrings returns sorted unique non-empty strings.
func UniqueStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// AnswersByType filters answer RRs by type.
func AnswersByType(rrs []dns.RR, qtype uint16) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		if rr.Header().Rrtype == qtype {
			out = append(out, rr)
		}
	}
	return out
}

// DMARCEnforcingPolicy reports whether a DMARC record applies an enforcing
// policy (quarantine or reject) to the domain and its subdomains. A missing sp
// tag inherits p, as defined by RFC 7489.
func DMARCEnforcingPolicy(record string) bool {
	record = strings.TrimSpace(record)
	if record == "" {
		return false
	}
	tags := map[string]string{}
	for _, part := range strings.Split(record, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		tags[strings.ToLower(strings.TrimSpace(kv[0]))] = strings.ToLower(strings.TrimSpace(kv[1]))
	}
	enforcing := func(p string) bool { return p == "reject" || p == "quarantine" }
	if !enforcing(tags["p"]) {
		return false
	}
	if sp, ok := tags["sp"]; ok && strings.TrimSpace(sp) != "" {
		return enforcing(sp)
	}
	return true
}
