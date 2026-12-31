// Package query implements dig/delv-style diagnostics on top of the shared
// resolver abstraction: raw record queries, DNSSEC chain validation summary
// and delegation traces.
package query

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/resolver"
)

// Options controls a single diagnostic query.
type Options struct {
	QType   uint16
	DNSSEC  bool
	Trace   bool
	TCP     bool
	Timeout time.Duration
}

// Validation summarizes DNSSEC status for an answer.
type Validation struct {
	Status  string   `json:"status"` // secure, insecure, bogus, unsigned
	Reason  string   `json:"reason"`
	AD      bool     `json:"ad"`
	Signers []string `json:"signers,omitempty"`
	Checks  []string `json:"checks,omitempty"`
}

// Hop is one delegation step in a trace.
type Hop struct {
	Zone  string   `json:"zone"`
	NS    []string `json:"ns,omitempty"`
	DS    []string `json:"ds,omitempty"`
	Error string   `json:"error,omitempty"`
}

// Result is a structured answer.
type Result struct {
	Name       string      `json:"name"`
	QType      string      `json:"type"`
	Server     string      `json:"server,omitempty"`
	Rcode      string      `json:"rcode"`
	Flags      []string    `json:"flags"`
	Answer     []string    `json:"answer"`
	Authority  []string    `json:"authority"`
	Additional []string    `json:"additional"`
	DNSSEC     *Validation `json:"dnssec,omitempty"`
	Trace      []Hop       `json:"trace,omitempty"`
	DurationNS int64       `json:"duration_ns"`
}

// Run executes one query. q may be any resolver.Querier (pool or test mock).
func Run(ctx context.Context, q resolver.Querier, name string, opts Options) (Result, error) {
	if opts.QType == 0 {
		opts.QType = dns.TypeA
	}
	if opts.Trace && !strings.Contains(name, ".") {
		// trace still works for a single label; nothing special to do here
	}
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), opts.QType)
	msg.RecursionDesired = true
	if opts.DNSSEC {
		msg.SetEdns0(1232, true)
	}
	started := time.Now()
	resp, err := q.Exchange(ctx, msg)
	if err != nil {
		return Result{}, err
	}
	if resp == nil {
		return Result{}, fmt.Errorf("query: empty response")
	}
	out := Result{
		Name:       strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), "."),
		QType:      dns.TypeToString[opts.QType],
		Rcode:      dns.RcodeToString[resp.Rcode],
		Flags:      flags(resp),
		Answer:     rrStrings(resp.Answer),
		Authority:  rrStrings(resp.Ns),
		Additional: rrStrings(resp.Extra),
		DurationNS: time.Since(started).Nanoseconds(),
	}
	if out.QType == "" {
		out.QType = fmt.Sprintf("TYPE%d", opts.QType)
	}
	if opts.DNSSEC || resp.AuthenticatedData {
		out.DNSSEC = Validate(ctx, q, name, opts.QType, resp)
	}
	if opts.Trace {
		out.Trace = TraceChain(ctx, q, name)
	}
	return out, nil
}

func flags(m *dns.Msg) []string {
	var out []string
	if m.Response {
		out = append(out, "qr")
	}
	if m.Authoritative {
		out = append(out, "aa")
	}
	if m.Truncated {
		out = append(out, "tc")
	}
	if m.RecursionDesired {
		out = append(out, "rd")
	}
	if m.RecursionAvailable {
		out = append(out, "ra")
	}
	if m.AuthenticatedData {
		out = append(out, "ad")
	}
	if m.CheckingDisabled {
		out = append(out, "cd")
	}
	return out
}

func rrStrings(rrs []dns.RR) []string {
	out := make([]string, 0, len(rrs))
	for _, rr := range rrs {
		out = append(out, rr.String())
	}
	return out
}

// Validate performs a local DNSSEC sanity check: RRSIG coverage, DS/DNSKEY
// match and signature verification, plus the upstream AD bit. It is a
// diagnostic summary, not a replacement for a full validating resolver on
// every edge case (e.g. NSEC3 opt-out proofs).
func Validate(ctx context.Context, q resolver.Querier, name string, qtype uint16, resp *dns.Msg) *Validation {
	v := &Validation{AD: resp.AuthenticatedData}
	if resp.AuthenticatedData {
		v.Status = "secure"
		v.Reason = "validated by upstream resolver (AD bit set)"
		v.Checks = append(v.Checks, "AD bit set")
	}
	var sigs []*dns.RRSIG
	signers := map[string]bool{}
	for _, rr := range resp.Answer {
		if sig, ok := rr.(*dns.RRSIG); ok {
			sigs = append(sigs, sig)
			if sig.SignerName != "" {
				signers[strings.ToLower(dns.Fqdn(sig.SignerName))] = true
			}
		}
	}
	for s := range signers {
		v.Signers = append(v.Signers, strings.TrimSuffix(s, "."))
	}
	sort.Strings(v.Signers)
	if len(sigs) == 0 {
		if v.Status == "" {
			v.Status = "insecure"
			v.Reason = "answer is not signed (no RRSIG)"
		}
		return v
	}

	for _, sig := range sigs {
		zone := strings.ToLower(dns.Fqdn(sig.SignerName))
		rrset := rrsetFor(resp.Answer, sig)
		if len(rrset) == 0 {
			continue
		}
		keysAns, err := q.Query(ctx, zone, dns.TypeDNSKEY)
		if err != nil {
			v.Checks = append(v.Checks, fmt.Sprintf("%s: DNSKEY query failed: %v", strings.TrimSuffix(zone, "."), err))
			continue
		}
		var keys []*dns.DNSKEY
		for _, rr := range keysAns {
			if k, ok := rr.(*dns.DNSKEY); ok {
				keys = append(keys, k)
			}
		}
		if len(keys) == 0 {
			v.Status = "bogus"
			v.Reason = fmt.Sprintf("signer %s publishes no DNSKEY", strings.TrimSuffix(zone, "."))
			v.Checks = append(v.Checks, "missing DNSKEY for signer")
			continue
		}
		// Match DS at the parent (root is the implicit trust anchor).
		trusted := zone == "."
		if !trusted {
			dsAns, derr := q.Query(ctx, zone, dns.TypeDS)
			if derr == nil {
				for _, rr := range dsAns {
					ds, ok := rr.(*dns.DS)
					if !ok {
						continue
					}
					for _, k := range keys {
						if k.KeyTag() == ds.KeyTag && k.Algorithm == ds.Algorithm {
							if comp := k.ToDS(ds.DigestType); comp != nil && strings.EqualFold(comp.Digest, ds.Digest) {
								trusted = true
							}
						}
					}
				}
			}
		}
		if !trusted {
			if v.Status == "" {
				v.Status = "insecure"
				v.Reason = fmt.Sprintf("no DS matches DNSKEY for signer %s (insecure delegation)", strings.TrimSuffix(zone, "."))
			}
			v.Checks = append(v.Checks, fmt.Sprintf("%s: DS/DNSKEY mismatch", strings.TrimSuffix(zone, ".")))
			continue
		}
		v.Checks = append(v.Checks, fmt.Sprintf("%s: DS matches DNSKEY", strings.TrimSuffix(zone, ".")))
		var key *dns.DNSKEY
		for _, k := range keys {
			if k.KeyTag() == sig.KeyTag && k.Algorithm == sig.Algorithm {
				key = k
				break
			}
		}
		if key == nil {
			v.Status = "bogus"
			v.Reason = fmt.Sprintf("RRSIG key tag %d alg %d not found in %s DNSKEY", sig.KeyTag, sig.Algorithm, strings.TrimSuffix(zone, "."))
			v.Checks = append(v.Checks, "missing signing key")
			continue
		}
		if verr := sig.Verify(key, rrset); verr != nil {
			v.Status = "bogus"
			v.Reason = fmt.Sprintf("RRSIG verification failed: %v", verr)
			v.Checks = append(v.Checks, "signature verification failed")
			continue
		}
		v.Checks = append(v.Checks, fmt.Sprintf("%s: RRSIG verified", dns.TypeToString[sig.TypeCovered]))
		if v.Status == "" {
			v.Status = "secure"
			v.Reason = "DS/DNSKEY chain matches and RRSIG verified locally"
		}
	}
	if v.Status == "" {
		v.Status = "insecure"
		v.Reason = "no verifiable DNSSEC chain for this answer"
	}
	return v
}

func rrsetFor(rrs []dns.RR, sig *dns.RRSIG) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		if rr.Header().Rrtype == sig.TypeCovered && strings.EqualFold(rr.Header().Name, sig.Hdr.Name) {
			out = append(out, rr)
		}
	}
	return out
}

// TraceChain queries NS and DS at each suffix of name to show the delegation
// path as seen by the configured recursive resolver.
func TraceChain(ctx context.Context, q resolver.Querier, name string) []Hop {
	labels := dns.SplitDomainName(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), "."))
	zones := []string{"."}
	for i := len(labels) - 1; i >= 0; i-- {
		z := strings.Join(labels[i:], ".") + "."
		zones = append(zones, z)
	}
	var hops []Hop
	for _, z := range zones {
		h := Hop{Zone: strings.TrimSuffix(z, ".")}
		if h.Zone == "" {
			h.Zone = "."
		}
		ns, err := q.Query(ctx, z, dns.TypeNS)
		if err != nil {
			h.Error = err.Error()
		}
		for _, rr := range ns {
			if n, ok := rr.(*dns.NS); ok {
				h.NS = append(h.NS, strings.TrimSuffix(strings.ToLower(n.Ns), "."))
			}
		}
		sort.Strings(h.NS)
		ds, derr := q.Query(ctx, z, dns.TypeDS)
		if derr == nil {
			for _, rr := range ds {
				if d, ok := rr.(*dns.DS); ok {
					h.DS = append(h.DS, fmt.Sprintf("keytag=%d alg=%d digesttype=%d", d.KeyTag, d.Algorithm, d.DigestType))
				}
			}
		}
		hops = append(hops, h)
	}
	return hops
}
