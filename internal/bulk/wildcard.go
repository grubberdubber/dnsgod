package bulk

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

// DetectWildcards probes a random label under each zone for A/AAAA/CNAME and
// returns zone -> TYPE -> wildcard response values.
func DetectWildcards(ctx context.Context, q interface {
	Query(context.Context, string, uint16) ([]dns.RR, error)
}, zones []string, qtypes []uint16, concurrencyLimit int) map[string]map[string]map[string]bool {
	probeTypes := []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME}
	// Probe every type that the caller may filter on.
	_ = qtypes
	out := map[string]map[string]map[string]bool{}
	seen := map[string]bool{}
	clean := []string{}
	for _, z := range zones {
		z = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(z)), ".")
		if z == "" || seen[z] {
			continue
		}
		seen[z] = true
		clean = append(clean, z)
	}
	if len(clean) == 0 {
		return out
	}
	if concurrencyLimit <= 0 {
		concurrencyLimit = 8
	}
	type probe struct {
		zone string
		typ  uint16
		name string
	}
	probes := []probe{}
	for _, z := range clean {
		randLabel := randomLabel()
		for _, t := range probeTypes {
			probes = append(probes, probe{zone: z, typ: t, name: randLabel + "." + z})
		}
	}
	sem := make(chan struct{}, concurrencyLimit)
	done := make(chan struct{}, len(probes))
	for _, p := range probes {
		go func(p probe) {
			sem <- struct{}{}
			defer func() { <-sem; done <- struct{}{} }()
			ans, err := q.Query(ctx, p.name, p.typ)
			if err != nil {
				return
			}
			typName := dns.TypeToString[p.typ]
			for _, rr := range ans {
				if rr.Header().Rrtype != p.typ {
					continue
				}
				val := renderValue(rr)
				if val == "" {
					continue
				}
				if out[p.zone] == nil {
					out[p.zone] = map[string]map[string]bool{}
				}
				if out[p.zone][typName] == nil {
					out[p.zone][typName] = map[string]bool{}
				}
				out[p.zone][typName][val] = true
			}
		}(p)
	}
	for range probes {
		<-done
	}
	return out
}

// FilterWildcards removes record values that match a detected wildcard for the
// host's zone. It returns the number of removed values and the updated results.
func FilterWildcards(results []Result, wildcard map[string]map[string]map[string]bool, zones []string) (int, []Result) {
	if len(wildcard) == 0 {
		return 0, results
	}
	ordered := append([]string(nil), zones...)
	sort.Slice(ordered, func(i, j int) bool { return len(ordered[i]) > len(ordered[j]) })
	removed := 0
	for i := range results {
		host := strings.ToLower(results[i].Host)
		zone := ""
		for _, z := range ordered {
			z = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
			if host == z || strings.HasSuffix(host, "."+z) {
				zone = z
				break
			}
		}
		if zone == "" || wildcard[zone] == nil {
			continue
		}
		for typ, values := range results[i].Records {
			wild := wildcard[zone][typ]
			if len(wild) == 0 {
				continue
			}
			kept := values[:0]
			for _, v := range values {
				if wild[v] {
					results[i].Filtered = append(results[i].Filtered, typ+" "+v)
					removed++
					continue
				}
				kept = append(kept, v)
			}
			if len(kept) == 0 {
				delete(results[i].Records, typ)
			} else {
				results[i].Records[typ] = kept
			}
		}
	}
	return removed, results
}

func randomLabel() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "dnsgod-wc-" + hex.EncodeToString(b[:])
}
