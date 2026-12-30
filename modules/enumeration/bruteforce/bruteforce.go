// Package bruteforce implements the enumeration.bruteforce module: wordlist
// subdomain discovery with wildcard filtering.
package bruteforce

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

// Module implements enumeration.bruteforce.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "enumeration.bruteforce" }
func (m *Module) Category() models.Category { return models.CategoryEnumeration }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Wordlist subdomain brute-force with wildcard detection and filtering."
}

type hit struct {
	name string
	ips  []string
}

// Run executes the brute-force enumeration.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("enumeration.bruteforce: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}
	words := opts.Wordlist
	if len(words) == 0 {
		return utilities.Result(m.Name(), target, started, nil, map[string]any{
			"skipped": "no wordlist provided (use --wordlist)",
		}), nil
	}

	findings := []models.Finding{}

	// Wildcard detection.
	rnd := fmt.Sprintf("dnsgod-wildcard-%d", time.Now().UnixNano())
	wildAns, _ := deps.Resolver.Query(ctx, rnd+"."+domain, dns.TypeA)
	wildIPs := map[string]bool{}
	for _, rr := range wildAns {
		if a, ok := rr.(*dns.A); ok {
			wildIPs[a.A.String()] = true
		}
	}
	if len(wildIPs) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"Wildcard DNS record detected",
			"Random labels under the domain resolve (wildcard). Results are filtered against the wildcard answer set to avoid false positives.").
			WithEvidence(utilities.Evidence(rnd+"."+domain, "A", utilities.RRsString(wildAns))).
			WithTag("wildcard"))
	}

	var mu sync.Mutex
	var hits []hit
	pool := concurrency.New(opts.ConcurrencyOrDefault(), 0)
	_ = pool.Map(ctx, len(words), func(ctx context.Context, i int) error {
		w := strings.ToLower(strings.TrimSpace(words[i]))
		w = strings.Trim(w, ".")
		if w == "" || strings.ContainsAny(w, " \t") {
			return nil
		}
		name := w + "." + domain
		ans, qerr := deps.Resolver.Query(ctx, name, dns.TypeA)
		if qerr != nil || len(ans) == 0 {
			return nil
		}
		ips := extractIPs(ans)
		if len(ips) == 0 {
			return nil
		}
		if len(wildIPs) > 0 && allIn(ips, wildIPs) {
			return nil
		}
		mu.Lock()
		hits = append(hits, hit{name: name, ips: ips})
		mu.Unlock()
		return nil
	})

	sort.Slice(hits, func(i, j int) bool { return hits[i].name < hits[j].name })
	subdomains := make([]string, 0, len(hits))
	for _, h := range hits {
		subdomains = append(subdomains, h.name)
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, h.name,
			"Subdomain discovered", fmt.Sprintf("Wordlist brute-force resolved %s to %s.", h.name, strings.Join(h.ips, ", "))).
			WithEvidence(utilities.Evidence(h.name, "A", strings.Join(h.ips, ", "))).
			WithTag("subdomain"))
	}

	data := map[string]any{
		"subdomains": subdomains,
		"wildcard":   len(wildIPs) > 0,
		"wordlist":   len(words),
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func extractIPs(rrs []dns.RR) []string {
	var ips []string
	for _, rr := range rrs {
		if a, ok := rr.(*dns.A); ok {
			ips = append(ips, a.A.String())
		}
	}
	return ips
}

func allIn(ips []string, set map[string]bool) bool {
	for _, ip := range ips {
		if !set[ip] {
			return false
		}
	}
	return len(ips) > 0
}
