// Package dkim implements assessment.dkim: DKIM selector discovery and key
// hygiene (revoked/empty keys, weak or malformed RSA keys, Ed25519 validity).
package dkim

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements assessment.dkim.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.dkim" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "DKIM selector audit: discovers selectors and checks revoked/empty keys, RSA key size and Ed25519 key validity."
}

var defaultSelectors = []string{
	"default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim",
	"s1", "s2", "s3", "m1", "mandrill", "sendgrid", "mailgun", "mg", "pm", "zoho",
	"zmail", "dkim1024", "dkim2048",
}

// Run enumerates DKIM selectors and validates public keys.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.dkim: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	selectors := append([]string(nil), defaultSelectors...)
	if v := opts.ExtraValue("dkim_selectors", ""); v != "" {
		selectors = nil
		selectors = append(selectors, splitList(v)...)
	}
	for _, w := range opts.Wordlist {
		w = strings.TrimSpace(strings.ToLower(w))
		if w != "" {
			selectors = append(selectors, w)
		}
	}
	selectors = utilities.UniqueStrings(selectors)

	findings := []models.Finding{}
	results := []map[string]any{}
	found := []string{}
	for _, sel := range selectors {
		if err := ctx.Err(); err != nil {
			break
		}
		sel = strings.TrimSpace(strings.ToLower(strings.TrimSuffix(sel, ".")))
		if sel == "" || strings.ContainsAny(sel, " \t/") {
			continue
		}
		name := sel + "._domainkey." + domain
		if err := deps.Guard.ValidateDomain(name); err != nil {
			continue
		}
		ans, qerr := deps.Resolver.Query(ctx, name, dns.TypeTXT)
		if qerr != nil {
			continue
		}
		record := ""
		for _, rr := range ans {
			t, ok := rr.(*dns.TXT)
			if !ok {
				continue
			}
			v := strings.TrimSpace(strings.Join(t.Txt, ""))
			lower := strings.ToLower(v)
			if strings.HasPrefix(lower, "v=dkim1") || strings.Contains(lower, "p=") {
				record = v
				break
			}
		}
		if record == "" {
			continue
		}
		found = append(found, sel)
		tags := parseTags(record)
		keyType := strings.ToLower(strings.TrimSpace(tags["k"]))
		if keyType == "" {
			keyType = "rsa"
		}
		p := strings.TrimSpace(tags["p"])
		entry := map[string]any{"selector": sel, "name": name, "record": record, "key_type": keyType}
		results = append(results, entry)

		if p == "" {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, name,
				"DKIM selector publishes a revoked/empty public key",
				fmt.Sprintf("%s publishes a DKIM record with an empty p= tag for selector %q. This marks the key as revoked; mail signed with it fails verification.", name, sel)).
				WithStatus("observed").
				WithEvidence(utilities.Evidence(name, "TXT", record)).
				WithReference("RFC 6376").
				WithTag("email", "dkim", "revoked"))
			continue
		}

		switch keyType {
		case "ed25519":
			raw, derr := base64.StdEncoding.DecodeString(p)
			if derr != nil || len(raw) != 32 {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, name,
					"DKIM Ed25519 public key is malformed",
					fmt.Sprintf("%s declares k=ed25519 but the p= value is not a valid 32-byte base64 Ed25519 key.", name)).
					WithEvidence(utilities.Evidence(name, "TXT", record)).
					WithReference("RFC 8463").WithTag("email", "dkim", "malformed-key"))
				continue
			}
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, name,
				"DKIM selector found (Ed25519)", fmt.Sprintf("%s publishes a valid Ed25519 DKIM public key.", name)).
				WithEvidence(utilities.Evidence(name, "TXT", record)).
				WithReference("RFC 8463").WithTag("email", "dkim").
				WithClassification(models.ClassificationInventory))
		case "rsa":
			raw, derr := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(p), ""))
			if derr != nil {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, name,
					"DKIM RSA public key is malformed",
					fmt.Sprintf("%s publishes an RSA DKIM key whose p= value is not valid base64.", name)).
					WithEvidence(utilities.Evidence(name, "TXT", record)).
					WithTag("email", "dkim", "malformed-key"))
				continue
			}
			pub, perr := x509.ParsePKIXPublicKey(raw)
			rsaKey, ok := pub.(*rsa.PublicKey)
			if perr != nil || !ok {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, name,
					"DKIM RSA public key could not be parsed",
					fmt.Sprintf("%s publishes an RSA DKIM key that is not a valid PKIX SubjectPublicKeyInfo RSA key.", name)).
					WithEvidence(utilities.Evidence(name, "TXT", record)).
					WithTag("email", "dkim", "malformed-key"))
				continue
			}
			bits := rsaKey.N.BitLen()
			entry["rsa_bits"] = bits
			if bits < 1024 {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, name,
					"DKIM RSA key shorter than 1024 bits",
					fmt.Sprintf("%s publishes a %d-bit RSA DKIM key. RFC 8301 requires at least 1024 bits; short keys can be factored by attackers and signatures forged.", name, bits)).
					WithEvidence(utilities.Evidence(name, "TXT", fmt.Sprintf("k=rsa rsa_bits=%d", bits))).
					WithRemediation("Rotate the DKIM key to RSA-2048 or Ed25519.").
					WithReference("RFC 8301", "RFC 6376").WithTag("email", "dkim", "weak-key"))
			} else if bits < 2048 {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, name,
					"DKIM RSA key shorter than 2048 bits",
					fmt.Sprintf("%s publishes a %d-bit RSA DKIM key. 1024-bit keys are still accepted but are below the current 2048-bit recommendation.", name, bits)).
					WithEvidence(utilities.Evidence(name, "TXT", fmt.Sprintf("k=rsa rsa_bits=%d", bits))).
					WithRemediation("Rotate the DKIM key to RSA-2048 or Ed25519.").
					WithReference("RFC 8301", "RFC 6376").WithTag("email", "dkim", "weak-key"))
			} else {
				findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, name,
					"DKIM selector found (RSA)", fmt.Sprintf("%s publishes a %d-bit RSA DKIM public key.", name, bits)).
					WithEvidence(utilities.Evidence(name, "TXT", fmt.Sprintf("k=rsa rsa_bits=%d", bits))).
					WithReference("RFC 6376").WithTag("email", "dkim").
					WithClassification(models.ClassificationInventory))
			}
		default:
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, name,
				"DKIM selector found with unknown key type",
				fmt.Sprintf("%s publishes a DKIM record with key type %q; only rsa and ed25519 are defined.", name, keyType)).
				WithEvidence(utilities.Evidence(name, "TXT", record)).
				WithTag("email", "dkim").
				WithClassification(models.ClassificationInventory))
		}
	}

	if len(found) == 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"No DKIM selector found from probed list",
			fmt.Sprintf("No DKIM TXT record was found for %d probed selector(s). The domain may not sign mail, or it may use a custom selector; add candidates with --extra dkim_selectors=sel1|sel2 or --wordlist.", len(selectors))).
			WithTag("email", "dkim", "not-found"))
	}

	data := map[string]any{
		"domain":        domain,
		"selectors":     selectors,
		"found":         found,
		"results":       results,
		"selectors_hit": len(found),
	}
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

func splitList(v string) []string {
	out := []string{}
	start := 0
	for i, r := range v {
		if r == ',' || r == '|' || r == ' ' || r == '\t' || r == '\n' {
			if s := strings.TrimSpace(v[start:i]); s != "" {
				out = append(out, s)
			}
			start = i + 1
		}
	}
	if s := strings.TrimSpace(v[start:]); s != "" {
		out = append(out, s)
	}
	return out
}

func parseTags(record string) map[string]string {
	tags := map[string]string{}
	for _, part := range strings.Split(record, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 {
			tags[strings.ToLower(strings.TrimSpace(kv[0]))] = strings.TrimSpace(kv[1])
		}
	}
	return tags
}
