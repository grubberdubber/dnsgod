// Package reverse implements the enumeration.reverse module: PTR sweeps for
// authorized IPs and small CIDRs with forward-confirmation checks.
package reverse

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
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

// Module implements enumeration.reverse.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "enumeration.reverse" }
func (m *Module) Category() models.Category { return models.CategoryEnumeration }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Reverse DNS (PTR) sweep for target IPs and small authorized CIDRs with forward-confirmed rDNS checks."
}

// maxCIDRHosts bounds CIDR expansion to avoid accidental huge sweeps.
const maxCIDRHosts = 256

// Run executes the PTR sweep.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}

	ips := append([]string(nil), target.IPs...)
	skippedCIDRs := []string{}
	for _, c := range target.CIDRs {
		expanded, err := expandCIDR(c, maxCIDRHosts)
		if err != nil {
			skippedCIDRs = append(skippedCIDRs, fmt.Sprintf("%s: %v", c, err))
			continue
		}
		ips = append(ips, expanded...)
	}
	ips = utilities.UniqueStrings(ips)
	if len(ips) == 0 {
		return utilities.Result(m.Name(), target, started, nil, map[string]any{
			"skipped":        "no target IPs or expandable CIDRs",
			"skipped_cidrs":  skippedCIDRs,
			"max_cidr_hosts": maxCIDRHosts,
		}), nil
	}
	for _, ip := range ips {
		if err := deps.Guard.ValidateIP(ip); err != nil {
			return models.Result{}, err
		}
	}

	type result struct {
		ip   string
		ptr  string
		conf bool
	}
	var mu sync.Mutex
	var results []result
	pool := concurrency.New(opts.ConcurrencyOrDefault(), 0)
	_ = pool.Map(ctx, len(ips), func(ctx context.Context, i int) error {
		ip := ips[i]
		rev, rerr := dns.ReverseAddr(ip)
		if rerr != nil {
			return nil
		}
		ans, qerr := deps.Resolver.Query(ctx, rev, dns.TypePTR)
		if qerr != nil || len(ans) == 0 {
			return nil
		}
		var names []string
		for _, rr := range ans {
			if p, ok := rr.(*dns.PTR); ok {
				names = append(names, strings.TrimSuffix(p.Ptr, "."))
			}
		}
		for _, name := range names {
			confirmed := false
			fwd, ferr := deps.Resolver.Query(ctx, name, dns.TypeA)
			if ferr == nil {
				for _, rr := range fwd {
					if a, ok := rr.(*dns.A); ok && a.A.String() == ip {
						confirmed = true
						break
					}
				}
			}
			mu.Lock()
			results = append(results, result{ip: ip, ptr: name, conf: confirmed})
			mu.Unlock()
		}
		return nil
	})

	sort.Slice(results, func(i, j int) bool { return results[i].ip < results[j].ip })
	findings := []models.Finding{}
	entries := make([]map[string]any, 0, len(results))
	for _, r := range results {
		entries = append(entries, map[string]any{"ip": r.ip, "ptr": r.ptr, "forward_confirmed": r.conf})
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, r.ip,
			"Reverse DNS record discovered",
			fmt.Sprintf("%s has PTR %s (forward-confirmed: %t).", r.ip, r.ptr, r.conf)).
			WithEvidence(utilities.Evidence(r.ip, "PTR", r.ptr)).
			WithTag("reverse-dns", "exposure"))
		if !r.conf {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, r.ip,
				"PTR record not forward-confirmed",
				fmt.Sprintf("PTR %s does not resolve back to %s. Stale or inconsistent reverse DNS may indicate legacy infrastructure.", r.ptr, r.ip)).
				WithEvidence(utilities.Evidence(r.ptr, "A", "does not resolve to "+r.ip)).
				WithTag("reverse-dns"))
		}
	}

	data := map[string]any{
		"ips_tested":     len(ips),
		"records":        entries,
		"skipped_cidrs":  skippedCIDRs,
		"max_cidr_hosts": maxCIDRHosts,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func expandCIDR(c string, maxHosts int) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(strings.TrimSpace(c))
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR")
	}
	if ip.To4() == nil {
		return nil, fmt.Errorf("IPv6 CIDR expansion not supported; pass explicit IPs")
	}
	ones, bits := ipnet.Mask.Size()
	count := 1 << (bits - ones)
	if count > maxHosts {
		return nil, fmt.Errorf("CIDR has %d addresses, exceeds expansion cap of %d; pass explicit IPs", count, maxHosts)
	}
	base := binary.BigEndian.Uint32(ipnet.IP.To4())
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		addr := make(net.IP, 4)
		binary.BigEndian.PutUint32(addr, base+uint32(i))
		if ones < 31 && (i == 0 || i == count-1) {
			continue // skip network and broadcast on normal subnets
		}
		out = append(out, addr.String())
	}
	return out, nil
}
