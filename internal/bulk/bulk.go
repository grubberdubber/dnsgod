// Package bulk resolves many hostnames in parallel across selected record
// types (dnsx-style batch probing).
package bulk

import (
	"context"
	"sort"
	"strings"
	"sync"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/concurrency"
	"github.com/grubberdubber/dnsgod/internal/resolver"
	"github.com/grubberdubber/dnsgod/pkg/fingerprint"
)

// Result holds the records found for one host.
type Result struct {
	Host     string              `json:"host"`
	Records  map[string][]string `json:"records,omitempty"`
	CDN      string              `json:"cdn,omitempty"`
	Filtered []string            `json:"filtered,omitempty"`
	Error    string              `json:"error,omitempty"`
}

// Resolve queries qtypes for every host concurrently and keeps deterministic
// input order.
func Resolve(ctx context.Context, q resolver.Querier, hosts []string, qtypes []uint16, concurrencyLimit int) []Result {
	if concurrencyLimit <= 0 {
		concurrencyLimit = 16
	}
	if len(qtypes) == 0 {
		qtypes = []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeNS, dns.TypeMX, dns.TypeTXT}
	}
	seen := map[string]bool{}
	clean := make([]string, 0, len(hosts))
	for _, h := range hosts {
		h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		clean = append(clean, h)
	}
	out := make([]Result, len(clean))
	pool := concurrency.New(concurrencyLimit, 0)
	_ = pool.Map(ctx, len(clean), func(ctx context.Context, i int) error {
		host := clean[i]
		res := Result{Host: host, Records: map[string][]string{}}
		for _, qt := range qtypes {
			ans, err := q.Query(ctx, host, qt)
			if err != nil {
				if res.Error == "" {
					res.Error = err.Error()
				}
				continue
			}
			for _, rr := range ans {
				if rr.Header().Rrtype != qt {
					continue
				}
				val := renderValue(rr)
				if val == "" {
					continue
				}
				name := dns.TypeToString[qt]
				res.Records[name] = append(res.Records[name], val)
			}
		}
		for k := range res.Records {
			res.Records[k] = uniqueSorted(res.Records[k])
		}
		for _, target := range res.Records["CNAME"] {
			if p, ok := fingerprint.MatchCNAME(target); ok && p.TakeoverRisk != "" {
				res.CDN = p.Name
				break
			}
		}
		out[i] = res
		return nil
	})
	return out
}

func renderValue(rr dns.RR) string {
	switch v := rr.(type) {
	case *dns.A:
		return v.A.String()
	case *dns.AAAA:
		return v.AAAA.String()
	case *dns.CNAME:
		return strings.TrimSuffix(v.Target, ".")
	case *dns.NS:
		return strings.TrimSuffix(v.Ns, ".")
	case *dns.MX:
		return strings.TrimSuffix(v.Mx, ".")
	case *dns.TXT:
		return strings.Join(v.Txt, " ")
	case *dns.SRV:
		return strings.TrimSuffix(v.Target, ".")
	case *dns.PTR:
		return strings.TrimSuffix(v.Ptr, ".")
	case *dns.CAA:
		return v.Tag + " " + v.Value
	default:
		return rr.String()
	}
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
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

// ParseTypes parses a comma-separated list of DNS record types.
func ParseTypes(s string) ([]uint16, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []uint16
	seen := map[uint16]bool{}
	for _, part := range strings.Split(s, ",") {
		name := strings.ToUpper(strings.TrimSpace(part))
		if name == "" {
			continue
		}
		t, ok := dns.StringToType[name]
		if !ok || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil, &InvalidTypeError{Value: s}
	}
	return out, nil
}

// InvalidTypeError reports an unknown DNS record type.
type InvalidTypeError struct{ Value string }

func (e *InvalidTypeError) Error() string { return "unknown DNS record type: " + e.Value }

var _ = sync.Mutex{}
