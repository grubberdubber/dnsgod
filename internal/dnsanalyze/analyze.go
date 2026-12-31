// Package dnsanalyze performs passive statistical analysis of DNS query logs
// for tunneling, data exfiltration, DGA and beaconing indicators (Zeek/RITA
// style) without sending any network traffic.
package dnsanalyze

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// Query is one observed DNS query.
type Query struct {
	Time   time.Time `json:"time,omitempty"`
	Client string    `json:"client,omitempty"`
	QName  string    `json:"qname"`
	Rcode  string    `json:"rcode,omitempty"`
}

// Finding is one anomaly detected in the query log.
type Finding struct {
	Kind     string   `json:"kind"`
	Severity string   `json:"severity"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Samples  []string `json:"samples,omitempty"`
}

// Report is the aggregate analysis result.
type Report struct {
	TotalQueries     int       `json:"total_queries"`
	UniqueQNames     int       `json:"unique_qnames"`
	UniqueClients    int       `json:"unique_clients"`
	NXDomain         int       `json:"nxdomain"`
	NXDomainRatio    float64   `json:"nxdomain_ratio"`
	AvgLabelLength   float64   `json:"avg_label_length"`
	MaxLabelLength   int       `json:"max_label_length"`
	AvgEntropy       float64   `json:"avg_label_entropy"`
	SuspiciousCount  int       `json:"suspicious_count"`
	Findings         []Finding `json:"findings"`
	SuspiciousSample []string  `json:"suspicious_samples,omitempty"`
}

type qStat struct {
	name    string
	label   string
	entropy float64
	kinds   []string
}

// Analyze computes indicators over queries. Timestamps are optional; beaconing
// is only assessed when timestamps are present.
func Analyze(queries []Query) Report {
	rep := Report{Findings: []Finding{}}
	if len(queries) == 0 {
		return rep
	}
	uniqueQ := map[string]bool{}
	clients := map[string]bool{}
	seenSusp := map[string]qStat{}
	labelTotal := 0
	labelCount := 0
	maxLabel := 0
	entropyTotal := 0.0
	entropyCount := 0
	baseSubs := map[string]map[string]bool{}

	type beaconKey struct {
		client string
		base   string
	}
	beaconTimes := map[beaconKey][]time.Time{}
	haveTime := false

	for _, q := range queries {
		qname := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(q.QName)), ".")
		if qname == "" {
			continue
		}
		rep.TotalQueries++
		uniqueQ[qname] = true
		if c := strings.TrimSpace(q.Client); c != "" {
			clients[c] = true
		}
		rc := strings.ToUpper(strings.TrimSpace(q.Rcode))
		if rc == "NXDOMAIN" || rc == "3" {
			rep.NXDomain++
		}
		labels := strings.Split(qname, ".")
		left := labels[0]
		labelTotal += len(left)
		labelCount++
		if len(left) > maxLabel {
			maxLabel = len(left)
		}
		ent := shannon(left)
		entropyTotal += ent
		entropyCount++
		kinds := labelIndicators(left, ent)
		last := qname
		if len(labels) >= 2 {
			last = strings.Join(labels[len(labels)-2:], ".")
		}
		if baseSubs[last] == nil {
			baseSubs[last] = map[string]bool{}
		}
		baseSubs[last][qname] = true
		if len(kinds) > 0 {
			if _, ok := seenSusp[qname]; !ok {
				seenSusp[qname] = qStat{name: qname, label: left, entropy: ent, kinds: kinds}
			}
		}
		if !q.Time.IsZero() {
			haveTime = true
			key := beaconKey{client: strings.TrimSpace(q.Client), base: last}
			beaconTimes[key] = append(beaconTimes[key], q.Time)
		}
	}

	rep.UniqueQNames = len(uniqueQ)
	rep.UniqueClients = len(clients)
	if rep.TotalQueries > 0 {
		rep.NXDomainRatio = round3(float64(rep.NXDomain) / float64(rep.TotalQueries))
	}
	if labelCount > 0 {
		rep.AvgLabelLength = round3(float64(labelTotal) / float64(labelCount))
	}
	if entropyCount > 0 {
		rep.AvgEntropy = round3(entropyTotal / float64(entropyCount))
	}
	rep.MaxLabelLength = maxLabel
	rep.SuspiciousCount = len(seenSusp)

	// Encoded / high-entropy labels.
	byKind := map[string][]string{}
	for _, s := range seenSusp {
		for _, k := range s.kinds {
			byKind[k] = append(byKind[k], s.name)
		}
	}
	for k := range byKind {
		sort.Strings(byKind[k])
	}
	encodedSamples := append([]string{}, byKind["base32-label"]...)
	encodedSamples = append(encodedSamples, byKind["hex-label"]...)
	encodedSamples = append(encodedSamples, byKind["base64-label"]...)
	if len(encodedSamples) > 0 {
		samples := sampleSlice(uniqueSorted(encodedSamples), 8)
		sev := "medium"
		if len(encodedSamples) < 3 {
			sev = "low"
		}
		rep.Findings = append(rep.Findings, Finding{
			Kind:     "encoded_labels",
			Severity: sev,
			Title:    "Encoded or high-entropy DNS labels observed",
			Detail:   "Labels look like Base32/Base64/hex or high-entropy payloads, a common DNS tunneling and data exfiltration indicator (ATT&CK T1071.004). Validate against known applications.",
			Samples:  samples,
		})
	}
	if len(byKind["dga-like"]) > 0 {
		rep.Findings = append(rep.Findings, Finding{
			Kind:     "dga_like",
			Severity: "low",
			Title:    "DGA-like domain labels observed",
			Detail:   "Labels have DGA heuristics (random-looking consonants/digits, low vowel ratio). Malware domain generation algorithms often show this pattern.",
			Samples:  sampleSlice(uniqueSorted(byKind["dga-like"]), 8),
		})
	}
	if len(byKind["long_label"]) > 0 {
		rep.Findings = append(rep.Findings, Finding{
			Kind:     "long_label",
			Severity: "low",
			Title:    "Unusually long DNS labels observed",
			Detail:   "One or more labels exceed 30 characters; long labels can carry encoded data or indicate tunneling.",
			Samples:  sampleSlice(uniqueSorted(byKind["long_label"]), 8),
		})
	}

	// High subdomain fan-out per base domain.
	fanout := []string{}
	for base, subs := range baseSubs {
		if len(subs) >= 50 {
			fanout = append(fanout, base)
		}
	}
	if len(fanout) > 0 {
		sort.Strings(fanout)
		rep.Findings = append(rep.Findings, Finding{
			Kind:     "subdomain_fanout",
			Severity: "medium",
			Title:    "High subdomain fan-out under a base domain",
			Detail:   "At least one base domain has 50 or more unique queried subdomains. This can indicate DNS tunneling, exfiltration or DGA activity.",
			Samples:  sampleSlice(fanout, 8),
		})
	}

	if rep.TotalQueries >= 10 && rep.NXDomainRatio >= 0.30 {
		rep.Findings = append(rep.Findings, Finding{
			Kind:     "nxdomain_ratio",
			Severity: "low",
			Title:    "High NXDOMAIN ratio",
			Detail:   "Many queries returned NXDOMAIN; this may indicate DGA, tunneling probes or misconfiguration.",
			Samples:  []string{rep.NXDomainRatioString()},
		})
	}

	if haveTime {
		for key, times := range beaconTimes {
			if len(times) < 4 {
				continue
			}
			if periodic(times) {
				rep.Findings = append(rep.Findings, Finding{
					Kind:     "beaconing",
					Severity: "medium",
					Title:    "Periodic query pattern (possible beaconing)",
					Detail:   "Queries for this base domain repeat at regular intervals (low timing variance), consistent with C2 beaconing or scheduled malware callbacks.",
					Samples:  []string{strings.Trim(key.client+" "+key.base, " ")},
				})
			}
		}
	}

	allSamples := []string{}
	for _, s := range seenSusp {
		allSamples = append(allSamples, s.name)
	}
	rep.SuspiciousSample = sampleSlice(uniqueSorted(allSamples), 10)
	sort.SliceStable(rep.Findings, func(i, j int) bool { return rep.Findings[i].Kind < rep.Findings[j].Kind })
	return rep
}

// NXDomainRatioString formats the ratio as a percentage.
func (r Report) NXDomainRatioString() string {
	return fmt.Sprintf("%.1f%%", r.NXDomainRatio*100)
}

func labelIndicators(label string, entropy float64) []string {
	kinds := []string{}
	if len(label) == 0 {
		return kinds
	}
	if len(label) >= 30 {
		kinds = append(kinds, "long_label")
	}
	if len(label) >= 16 && isHex(label) {
		kinds = append(kinds, "hex-label")
	}
	if len(label) >= 16 && isBase32(label) {
		kinds = append(kinds, "base32-label")
	}
	if len(label) >= 20 && isBase64ish(label) {
		kinds = append(kinds, "base64-label")
	}
	if len(label) >= 12 && entropy >= 3.5 && !containsKind(kinds, "hex-label") && !containsKind(kinds, "base32-label") && !containsKind(kinds, "base64-label") {
		kinds = append(kinds, "high-entropy")
	}
	if len(label) >= 8 && len(label) <= 30 && !strings.Contains(label, "-") && dgaLike(label) {
		kinds = append(kinds, "dga-like")
	}
	return kinds
}

func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	for _, r := range s {
		counts[r]++
	}
	n := float64(len([]rune(s)))
	h := 0.0
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return round3(h)
}

func isHex(s string) bool {
	digits := 0
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r >= 'a' && r <= 'f':
		default:
			return false
		}
	}
	return digits > 0
}

func isBase32(s string) bool {
	digits := 0
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '2' && r <= '7':
			digits++
		default:
			return false
		}
	}
	return digits > 0 && len(s) >= 16
}

func isBase64ish(s string) bool {
	hasUpper, hasLower, hasDigit := false, false, false
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= '0' && r <= '9':
			hasDigit = true
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return hasUpper && hasLower && hasDigit
}

func dgaLike(label string) bool {
	vowels, consonants, digits := 0, 0, 0
	cluster, maxCluster := 0, 0
	for _, r := range label {
		switch {
		case r >= '0' && r <= '9':
			digits++
			cluster = 0
		case strings.ContainsRune("aeiou", r):
			vowels++
			cluster = 0
		case r >= 'a' && r <= 'z':
			consonants++
			cluster++
			if cluster > maxCluster {
				maxCluster = cluster
			}
		}
	}
	total := len(label)
	if total == 0 {
		return false
	}
	vowelRatio := float64(vowels) / float64(total)
	digitRatio := float64(digits) / float64(total)
	return maxCluster >= 4 && vowelRatio < 0.25 && (digitRatio > 0 || maxCluster >= 5)
}

func periodic(times []time.Time) bool {
	cp := append([]time.Time(nil), times...)
	sort.Slice(cp, func(i, j int) bool { return cp[i].Before(cp[j]) })
	intervals := []float64{}
	for i := 1; i < len(cp); i++ {
		d := cp[i].Sub(cp[i-1]).Seconds()
		if d <= 0 {
			continue
		}
		intervals = append(intervals, d)
	}
	if len(intervals) < 3 {
		return false
	}
	mean := 0.0
	for _, v := range intervals {
		mean += v
	}
	mean /= float64(len(intervals))
	if mean < 0.5 || mean > 86400 {
		return false
	}
	variance := 0.0
	for _, v := range intervals {
		d := v - mean
		variance += d * d
	}
	variance /= float64(len(intervals))
	cv := math.Sqrt(variance) / mean
	return cv < 0.20
}

func containsKind(kinds []string, k string) bool {
	for _, x := range kinds {
		if x == k {
			return true
		}
	}
	return false
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func sampleSlice(in []string, max int) []string {
	if len(in) <= max {
		return in
	}
	return in[:max]
}

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }
