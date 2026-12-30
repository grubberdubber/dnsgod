// Package permutation implements the enumeration.permutation module:
// name-variation discovery derived from a small base wordlist.
package permutation

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/concurrency"
	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements enumeration.permutation.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "enumeration.permutation" }
func (m *Module) Category() models.Category { return models.CategoryEnumeration }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierDeep }
func (m *Module) Description() string {
	return "Subdomain permutation engine: generates affix variations from base words and resolves them."
}

var defaultWords = []string{"www", "api", "dev", "staging", "test", "mail", "admin", "portal", "app", "cdn"}

var prefixes = []string{"dev-", "staging-", "test-", "admin-", "api-", "prod-", "internal-"}
var suffixes = []string{"-dev", "-staging", "-test", "-admin", "-api", "-prod", "-backup", "-old", "-new", "-internal", "1", "2"}

// Run executes the permutation enumeration.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("enumeration.permutation: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	base := opts.Wordlist
	if len(base) == 0 {
		base = defaultWords
	}
	seen := map[string]bool{}
	var names []string
	for _, raw := range base {
		w := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
		if w == "" {
			continue
		}
		candidates := []string{w}
		for _, p := range prefixes {
			candidates = append(candidates, p+w)
		}
		for _, s := range suffixes {
			candidates = append(candidates, w+s)
		}
		for _, c := range candidates {
			if c == "" || strings.HasPrefix(c, "-") {
				continue
			}
			fqdn := c + "." + domain
			if seen[fqdn] {
				continue
			}
			seen[fqdn] = true
			names = append(names, fqdn)
		}
	}

	// Wildcard detection.
	rnd := fmt.Sprintf("dnsgod-perm-%d.%s", time.Now().UnixNano(), domain)
	wildAns, _ := deps.Resolver.Query(ctx, rnd, dns.TypeA)
	wildIPs := map[string]bool{}
	for _, rr := range wildAns {
		if a, ok := rr.(*dns.A); ok {
			wildIPs[a.A.String()] = true
		}
	}

	type hit struct {
		name string
		ips  []string
	}
	var mu sync.Mutex
	var hits []hit
	pool := concurrency.New(opts.ConcurrencyOrDefault(), 0)
	_ = pool.Map(ctx, len(names), func(ctx context.Context, i int) error {
		name := names[i]
		ans, qerr := deps.Resolver.Query(ctx, name, dns.TypeA)
		if qerr != nil || len(ans) == 0 {
			return nil
		}
		var ips []string
		for _, rr := range ans {
			if a, ok := rr.(*dns.A); ok {
				ips = append(ips, a.A.String())
			}
		}
		if len(ips) == 0 {
			return nil
		}
		if len(wildIPs) > 0 {
			allWild := true
			for _, ip := range ips {
				if !wildIPs[ip] {
					allWild = false
					break
				}
			}
			if allWild {
				return nil
			}
		}
		mu.Lock()
		hits = append(hits, hit{name: name, ips: ips})
		mu.Unlock()
		return nil
	})

	sort.Slice(hits, func(i, j int) bool { return hits[i].name < hits[j].name })
	findings := []models.Finding{}
	subdomains := make([]string, 0, len(hits))
	for _, h := range hits {
		subdomains = append(subdomains, h.name)
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, h.name,
			"Permutation subdomain discovered",
			fmt.Sprintf("Permutation %s resolved to %s.", h.name, strings.Join(h.ips, ", "))).
			WithEvidence(utilities.Evidence(h.name, "A", strings.Join(h.ips, ", "))).
			WithTag("subdomain", "permutation"))
	}

	data := map[string]any{
		"subdomains": subdomains,
		"tested":     len(names),
		"wildcard":   len(wildIPs) > 0,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
