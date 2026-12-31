// Package asn implements intelligence.asn: ASN, prefix and organisation
// mapping via Team Cymru DNS-origin lookups.
package asn

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements intelligence.asn.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "intelligence.asn" }
func (m *Module) Category() models.Category { return models.CategoryIntelligence }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "ASN, prefix, country and organisation intelligence for resolved IPs via Team Cymru DNS lookups."
}

// Run maps target A records to ASN information.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("intelligence.asn: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	ans, qerr := deps.Resolver.Query(ctx, domain, dns.TypeA)
	if qerr != nil {
		return models.Result{}, fmt.Errorf("intelligence.asn: A lookup failed: %w", qerr)
	}
	var ips []string
	for _, rr := range ans {
		if a, ok := rr.(*dns.A); ok {
			ips = append(ips, a.A.String())
		}
	}
	ips = utilities.UniqueStrings(ips)
	if len(ips) == 0 {
		return utilities.Result(m.Name(), target, started, nil, map[string]any{"skipped": "no A records"}), nil
	}

	findings := []models.Finding{}
	entries := []map[string]any{}
	invalidEntries := []map[string]any{}
	orgCache := map[string]string{}

	type ipEvidence struct {
		ip    string
		query string
		raw   string
	}
	type asnGroup struct {
		asn, prefix, country, registry, date, org string
		observations                              []ipEvidence
	}
	groups := []*asnGroup{}
	groupIndex := map[string]*asnGroup{}

	for _, ip := range ips {
		if err := ctx.Err(); err != nil {
			break
		}
		if err := deps.Guard.ValidateIP(ip); err != nil {
			continue
		}
		rev := reverseIPv4(ip)
		if rev == "" {
			continue
		}
		originName := rev + ".origin.asn.cymru.com"
		txts, oerr := queryTXT(ctx, deps, originName)
		if oerr != nil || len(txts) == 0 {
			continue
		}
		asn, prefix, country, registry, date, perr := parseOrigin(txts[0])
		if perr != nil {
			invalidEntries = append(invalidEntries, map[string]any{
				"ip": ip, "query": originName, "raw": txts[0], "reason": perr.Error(),
			})
			continue
		}
		org := ""
		if cached, ok := orgCache[asn]; ok {
			org = cached
		} else {
			orgTXT, aerr := queryTXT(ctx, deps, "AS"+asn+".asn.cymru.com")
			if aerr == nil && len(orgTXT) > 0 {
				org = parseOrg(orgTXT[0])
			}
			orgCache[asn] = org
		}
		entry := map[string]any{
			"ip": ip, "asn": asn, "prefix": prefix, "country": country,
			"registry": registry, "date": date, "org": org,
		}
		entries = append(entries, entry)

		// Group addresses that share an ASN and prefix into a single
		// inventory finding instead of emitting one info item per IP.
		key := asn + "|" + prefix
		group, ok := groupIndex[key]
		if !ok {
			group = &asnGroup{
				asn: asn, prefix: prefix, country: country, registry: registry, date: date, org: org,
			}
			groupIndex[key] = group
			groups = append(groups, group)
		}
		group.observations = append(group.observations, ipEvidence{ip: ip, query: originName, raw: txts[0]})
	}

	for _, g := range groups {
		title := "ASN mapping: AS" + g.asn
		if g.org != "" {
			title += " (" + g.org + ")"
		}
		ipList := make([]string, 0, len(g.observations))
		evidence := make([]models.Evidence, 0, len(g.observations))
		for _, obs := range g.observations {
			ipList = append(ipList, obs.ip)
			evidence = append(evidence, utilities.Evidence(obs.query, "TXT", obs.raw))
		}
		desc := fmt.Sprintf("%d IP(s) map to AS%s (prefix %s, country %s, registry %s, allocated %s, org %s): %s.",
			len(ipList), g.asn, g.prefix, g.country, g.registry, g.date, g.org, strings.Join(ipList, ", "))
		finding := models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, target.Domain,
			title, desc).
			WithEvidence(evidence...).
			WithTag("asn", "intelligence").
			WithAsset(g.prefix).WithClassification(models.ClassificationInventory).
			WithAssetType("infrastructure").WithRecordType("TXT").
			WithOccurrences(len(ipList))
		findings = append(findings, finding)
	}

	data := map[string]any{"ips": ips, "asn_map": entries}
	if len(invalidEntries) > 0 {
		data["invalid_entries"] = invalidEntries
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func queryTXT(ctx context.Context, deps core.Deps, name string) ([]string, error) {
	ans, err := deps.Resolver.Query(ctx, name, dns.TypeTXT)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rr := range ans {
		if t, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(t.Txt, ""))
		}
	}
	return out, nil
}

func reverseIPv4(ip string) string {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return ""
	}
	return parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0]
}

// parseOrigin validates a Team Cymru bulk-origin TXT response. Invalid ASNs
// (non-numeric or outside the 32-bit range 1..4294967295) or malformed prefixes
// are rejected so corrupted replies never become confirmed intelligence.
func parseOrigin(txt string) (asn, prefix, country, registry, date string, err error) {
	parts := strings.Split(txt, "|")
	if len(parts) < 2 {
		return "", "", "", "", "", fmt.Errorf("malformed origin response: expected at least 2 fields")
	}
	fields := strings.Fields(parts[0])
	if len(fields) == 0 {
		return "", "", "", "", "", fmt.Errorf("malformed origin response: missing ASN field")
	}
	asn = fields[0]
	if !validASN(asn) {
		return "", "", "", "", "", fmt.Errorf("invalid ASN %q: must be numeric in range 1..4294967295", asn)
	}
	prefix = strings.TrimSpace(parts[1])
	if _, _, perr := net.ParseCIDR(prefix); perr != nil {
		return "", "", "", "", "", fmt.Errorf("invalid prefix %q", prefix)
	}
	if len(parts) > 2 {
		country = strings.TrimSpace(parts[2])
	}
	if len(parts) > 3 {
		registry = strings.TrimSpace(parts[3])
	}
	if len(parts) > 4 {
		date = strings.TrimSpace(parts[4])
	}
	return asn, prefix, country, registry, date, nil
}

func validASN(s string) bool {
	if s == "" || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	n, err := strconv.ParseUint(s, 10, 32)
	return err == nil && n >= 1
}

func parseOrg(txt string) string {
	parts := strings.Split(txt, "|")
	if len(parts) == 0 {
		return ""
	}
	return strings.TrimSpace(parts[len(parts)-1])
}
