// Package nsec3 implements enumeration.nsec3: NSEC3 hash enumeration using a
// wordlist, plus opt-out detection.
package nsec3

import (
	"context"
	"crypto/sha1"
	"encoding/base32"
	"encoding/hex"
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

// Module implements enumeration.nsec3.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "enumeration.nsec3" }
func (m *Module) Category() models.Category { return models.CategoryEnumeration }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierDeep }
func (m *Module) Description() string {
	return "NSEC3 hash enumeration: computes RFC 5155 hashes for a wordlist and probes the zone; detects opt-out."
}

var defaultWords = []string{
	"www", "api", "mail", "dev", "staging", "test", "admin", "vpn", "portal", "app",
	"ns1", "ns2", "blog", "shop", "docs", "support", "cdn", "static", "internal", "git",
}

// Run enumerates NSEC3 hashes.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("enumeration.nsec3: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	paramAns, perr := deps.Resolver.Query(ctx, domain, dns.TypeNSEC3PARAM)
	if perr != nil {
		return models.Result{}, fmt.Errorf("enumeration.nsec3: NSEC3PARAM query failed: %w", perr)
	}
	var param *dns.NSEC3PARAM
	for _, rr := range paramAns {
		if p, ok := rr.(*dns.NSEC3PARAM); ok {
			param = p
			break
		}
	}
	if param == nil {
		return utilities.Result(m.Name(), target, started, nil, map[string]any{
			"skipped": "no NSEC3PARAM record (zone does not use NSEC3)",
		}), nil
	}
	if param.Hash != dns.SHA1 {
		return utilities.Result(m.Name(), target, started, nil, map[string]any{
			"skipped":        "unsupported NSEC3 hash algorithm",
			"hash_algorithm": param.Hash,
			"nsec3param":     param.String(),
			"supported_algs": "1 (SHA-1)",
		}), nil
	}

	salt, serr := parseSalt(param.Salt)
	if serr != nil {
		return models.Result{}, fmt.Errorf("enumeration.nsec3: invalid NSEC3 salt: %w", serr)
	}
	words := opts.Wordlist
	if len(words) == 0 {
		words = defaultWords
	}
	words = utilities.UniqueStrings(words)

	findings := []models.Finding{}
	if param.Flags&1 != 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"NSEC3 opt-out enabled",
			"The NSEC3PARAM record sets the opt-out flag. Unsigned delegations are not covered by authenticated denial of existence, which is normal for some zones but reduces enumeration resistance.").
			WithEvidence(utilities.Evidence(domain, "NSEC3PARAM", param.String())).
			WithReference("RFC 5155").WithTag("dnssec", "nsec3"))
	}

	var mu sync.Mutex
	recovered := []string{}
	tested := 0
	pool := concurrency.New(opts.ConcurrencyOrDefault(), 0)
	_ = pool.Map(ctx, len(words), func(ctx context.Context, i int) error {
		word := strings.Trim(strings.ToLower(strings.TrimSpace(words[i])), ".")
		if word == "" || strings.ContainsAny(word, " \t") {
			return nil
		}
		fqdn := word + "." + domain
		hash := nsec3Hash(fqdn, salt, param.Iterations)
		qname := hash + "." + domain
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(qname), dns.TypeNSEC3)
		msg.RecursionDesired = true
		msg.SetEdns0(1232, true)
		resp, qerr := deps.Resolver.Exchange(ctx, msg)
		if qerr != nil || resp == nil {
			return nil
		}
		mu.Lock()
		tested++
		mu.Unlock()
		if hasNSEC3Owner(resp, qname) {
			mu.Lock()
			recovered = append(recovered, word)
			mu.Unlock()
		}
		return nil
	})

	sort.Strings(recovered)
	for _, word := range recovered {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, word+"."+domain,
			"NSEC3 name recovered: "+word,
			fmt.Sprintf("The NSEC3 hash of %s.%s exists in the zone, so the name is present.", word, domain)).
			WithEvidence(utilities.Evidence(nsec3Hash(word+"."+domain, salt, param.Iterations)+"."+domain, "NSEC3", "matching NSEC3 owner")).
			WithTag("dnssec", "nsec3", "enumeration"))
	}
	if len(recovered) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"NSEC3 zone enumeration recovered names",
			fmt.Sprintf("%d of %d wordlist names were confirmed through NSEC3 hashes: %s. NSEC3 slows but does not prevent zone enumeration.", len(recovered), len(words), strings.Join(sample(recovered, 10), ", "))).
			WithEvidence(utilities.Evidence(domain, "NSEC3", strings.Join(sample(recovered, 10), ", "))).
			WithReference("CWE-200", "RFC 5155").WithTag("dnssec", "nsec3", "enumeration"))
	}

	data := map[string]any{
		"nsec3param":      param.String(),
		"hash_algorithm":  param.Hash,
		"iterations":      param.Iterations,
		"salt":            param.Salt,
		"opt_out":         param.Flags&1 != 0,
		"words_tested":    len(words),
		"probes_answered": tested,
		"recovered":       recovered,
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func parseSalt(salt string) ([]byte, error) {
	salt = strings.TrimSpace(salt)
	if salt == "" || salt == "-" {
		return nil, nil
	}
	return hex.DecodeString(salt)
}

func hasNSEC3Owner(resp *dns.Msg, qname string) bool {
	want := dns.Fqdn(strings.ToLower(qname))
	check := func(rrs []dns.RR) bool {
		for _, rr := range rrs {
			if _, ok := rr.(*dns.NSEC3); ok {
				if strings.ToLower(rr.Header().Name) == want {
					return true
				}
			}
		}
		return false
	}
	return check(resp.Answer) || check(resp.Ns)
}

func canonicalWire(name string) []byte {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	var out []byte
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			if len(label) > 63 {
				label = label[:63]
			}
			out = append(out, byte(len(label)))
			out = append(out, label...)
		}
	}
	out = append(out, 0)
	return out
}

// nsec3Hash implements the RFC 5155 SHA-1 NSEC3 hash and base32hex encoding.
func nsec3Hash(name string, salt []byte, iterations uint16) string {
	digest := sha1.Sum(append(canonicalWire(name), salt...))
	sum := digest[:]
	for i := 0; i < int(iterations); i++ {
		h := sha1.New()
		h.Write(sum)
		h.Write(salt)
		sum = h.Sum(nil)
	}
	return strings.ToLower(base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(sum))
}

func sample(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return in[:n]
}
