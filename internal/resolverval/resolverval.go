// Package resolverval validates public DNS resolvers: reachability, answer
// consistency against a reference resolver, and NXDOMAIN hijacking on .invalid.
package resolverval

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/concurrency"
	"github.com/grubberdubber/dnsgod/internal/resolver"
)

// Status values.
const (
	StatusClean          = "clean"
	StatusNXDomainHijack = "nxdomain_hijack"
	StatusMismatch       = "mismatch"
	StatusFailed         = "failed"
)

// Result describes one resolver validation.
type Result struct {
	Resolver string   `json:"resolver"`
	Status   string   `json:"status"`
	OK       bool     `json:"ok"`
	Answers  []string `json:"answers,omitempty"`
	Poison   []string `json:"poison_answers,omitempty"`
	Error    string   `json:"error,omitempty"`
	RTTms    int64    `json:"rtt_ms"`
}

// Options controls Check.
type Options struct {
	Domain      string
	Reference   string
	Timeout     time.Duration
	Concurrency int
}

func newPool(server string, timeout time.Duration) *resolver.Pool {
	return resolver.New(resolver.Config{
		Servers:      []string{server},
		Timeout:      timeout,
		Attempts:     1,
		EDNS0:        true,
		DisableCache: true,
	})
}

func aValues(rrs []dns.RR) []string {
	out := []string{}
	for _, rr := range rrs {
		if a, ok := rr.(*dns.A); ok {
			out = append(out, a.A.String())
		}
	}
	sort.Strings(out)
	return out
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Check validates each resolver in resolvers against the reference resolver for
// a single authorized domain and an NXDOMAIN probe under .invalid.
func Check(ctx context.Context, resolvers []string, opts Options) ([]Result, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 16
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(opts.Domain)), ".")
	if domain == "" {
		return nil, fmt.Errorf("resolverval: domain required")
	}
	reference := strings.TrimSpace(opts.Reference)
	if reference == "" {
		reference = "1.1.1.1"
	}
	refPool := newPool(reference, opts.Timeout)
	refAns, err := refPool.Query(ctx, domain, dns.TypeA)
	if err != nil {
		return nil, fmt.Errorf("resolverval: reference %s failed: %w", reference, err)
	}
	expected := aValues(refAns)

	clean := []string{}
	seen := map[string]bool{}
	for _, r := range resolvers {
		r = strings.TrimSpace(r)
		if r == "" || strings.HasPrefix(r, "#") || seen[r] {
			continue
		}
		seen[r] = true
		clean = append(clean, r)
	}
	out := make([]Result, len(clean))
	pool := concurrency.New(opts.Concurrency, 0)
	_ = pool.Map(ctx, len(clean), func(ctx context.Context, i int) error {
		server := clean[i]
		res := Result{Resolver: server}
		start := time.Now()
		p := newPool(server, opts.Timeout)

		ans, qerr := p.Query(ctx, domain, dns.TypeA)
		if qerr != nil {
			res.Status = StatusFailed
			res.Error = qerr.Error()
			res.RTTms = time.Since(start).Milliseconds()
			out[i] = res
			return nil
		}
		res.Answers = aValues(ans)

		// NXDOMAIN hijack check: a random name under the reserved .invalid TLD
		// must not resolve anywhere.
		var rb [8]byte
		_, _ = rand.Read(rb[:])
		probe := "dnsgod-probe-" + hex.EncodeToString(rb[:]) + ".invalid"
		pAns, pErr := p.Query(ctx, probe, dns.TypeA)
		if pErr != nil {
			res.Status = StatusFailed
			res.Error = pErr.Error()
			res.RTTms = time.Since(start).Milliseconds()
			out[i] = res
			return nil
		}
		for _, rr := range pAns {
			if a, ok := rr.(*dns.A); ok {
				res.Poison = append(res.Poison, a.A.String())
			}
			if aaaa, ok := rr.(*dns.AAAA); ok {
				res.Poison = append(res.Poison, aaaa.AAAA.String())
			}
		}
		res.RTTms = time.Since(start).Milliseconds()
		switch {
		case len(res.Poison) > 0:
			res.Status = StatusNXDomainHijack
		case !sameSet(res.Answers, expected):
			res.Status = StatusMismatch
		default:
			res.Status = StatusClean
			res.OK = true
		}
		out[i] = res
		return nil
	})
	return out, nil
}

// CleanResolvers returns only the resolver addresses with status clean.
func CleanResolvers(results []Result) []string {
	out := []string{}
	for _, r := range results {
		if r.OK {
			out = append(out, r.Resolver)
		}
	}
	return out
}
