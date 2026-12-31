// Package registrar implements assessment.registrar: domain registration
// posture from RDAP (transfer lock, delete lock, expiry, status, registrar,
// DNSSEC delegation).
package registrar

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

var (
	defaultRDAPBase  = "https://rdap.org/domain/"
	rdapBootstrapURL = "https://data.iana.org/rdap/dns.json"
)

// Module implements assessment.registrar.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.registrar" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Domain registration posture via RDAP: transfer/delete locks, expiry window, pending status, registrar and DNSSEC delegation."
}

type rdapDomain struct {
	LDHName string   `json:"ldhName"`
	Status  []string `json:"status"`
	Events  []struct {
		EventAction string `json:"eventAction"`
		EventDate   string `json:"eventDate"`
	} `json:"events"`
	Entities []struct {
		Roles      []string `json:"roles"`
		VCardArray []any    `json:"vcardArray"`
	} `json:"entities"`
	SecureDNS *struct {
		DelegationSigned bool `json:"delegationSigned"`
	} `json:"secureDNS"`
	Nameservers []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
}

// Run queries RDAP and evaluates registration posture.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.registrar: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	configuredURL := strings.TrimSpace(opts.ExtraValue("rdap_url", ""))
	rdapURL := configuredURL
	rdapSource := "configured"
	if rdapURL == "" {
		base := strings.TrimSpace(opts.ExtraValue("rdap_base", defaultRDAPBase))
		if !strings.HasSuffix(base, "/") {
			base += "/"
		}
		rdapURL = base + url.PathEscape(domain)
		rdapSource = "default"
	}
	timeout := opts.TimeoutOrDefault() * 3
	httpOpts := utilities.HTTPOptions{
		Timeout:  timeout,
		Attempts: 3,
		MaxBytes: 1 << 20,
		Headers:  map[string]string{"Accept": "application/rdap+json, application/json"},
	}
	fetchErrText := ""
	httpRes, err := utilities.HTTPGet(ctx, rdapURL, httpOpts)
	if err == nil && httpRes.StatusCode != http.StatusOK {
		err = fmt.Errorf("RDAP %s returned HTTP %d", rdapURL, httpRes.StatusCode)
	}
	if err != nil && configuredURL == "" {
		// rdap.org is a convenience redirector; when it is unavailable or
		// returns an error, query the TLD's authoritative RDAP base directly
		// via the IANA bootstrap registry.
		primaryErr := err
		if fallbackURL, berr := bootstrapRDAPURL(ctx, domain, timeout); berr == nil {
			fbRes, ferr := utilities.HTTPGet(ctx, fallbackURL, httpOpts)
			if ferr == nil && fbRes.StatusCode != http.StatusOK {
				ferr = fmt.Errorf("RDAP %s returned HTTP %d", fallbackURL, fbRes.StatusCode)
			}
			if ferr == nil {
				httpRes = fbRes
				rdapURL = fallbackURL
				rdapSource = "iana-bootstrap"
				fetchErrText = primaryErr.Error()
				err = nil
			} else {
				err = fmt.Errorf("%v; direct registry fallback failed: %v", primaryErr, ferr)
			}
		} else {
			err = fmt.Errorf("%v; direct registry bootstrap failed: %v", primaryErr, berr)
		}
	}
	if err != nil {
		return models.Result{}, fmt.Errorf("assessment.registrar: RDAP request failed: %w", err)
	}
	var doc rdapDomain
	if err := json.Unmarshal(httpRes.Body, &doc); err != nil {
		return models.Result{}, fmt.Errorf("assessment.registrar: decode RDAP JSON: %w", err)
	}

	findings := []models.Finding{}
	data := map[string]any{
		"rdap_url": rdapURL, "rdap_source": rdapSource,
		"rdap_http_status": httpRes.StatusCode, "rdap_attempts": httpRes.Attempts,
	}
	if fetchErrText != "" {
		data["rdap_primary_error"] = fetchErrText
	}

	// Status list.
	statuses := make([]string, 0, len(doc.Status))
	statusSet := map[string]bool{}
	for _, s := range doc.Status {
		raw := strings.TrimSpace(s)
		key := normalizeRDAPStatus(raw)
		if key == "" {
			continue
		}
		statuses = append(statuses, raw)
		statusSet[key] = true
	}
	data["statuses"] = statuses

	// Registrar name from vCard fn.
	registrarName := ""
	for _, ent := range doc.Entities {
		isRegistrar := false
		for _, r := range ent.Roles {
			if strings.EqualFold(strings.TrimSpace(r), "registrar") {
				isRegistrar = true
				break
			}
		}
		if !isRegistrar {
			continue
		}
		if name := vcardFN(ent.VCardArray); name != "" {
			registrarName = name
			break
		}
	}
	data["registrar"] = registrarName

	// Events.
	events := map[string]string{}
	var expiration time.Time
	for _, ev := range doc.Events {
		action := strings.ToLower(strings.TrimSpace(ev.EventAction))
		if action == "" {
			continue
		}
		events[action] = ev.EventDate
		if t, perr := parseRDAPTime(ev.EventDate); perr == nil {
			if action == "expiration" {
				expiration = t
			}
		}
	}
	data["events"] = events

	if !expiration.IsZero() {
		data["expiration"] = expiration.UTC().Format(time.RFC3339)
		daysLeft := int(time.Until(expiration).Hours() / 24)
		data["days_left"] = daysLeft

		ev := utilities.Evidence(rdapURL, "RDAP expiration", expiration.UTC().Format(time.RFC3339))
		switch {
		case daysLeft < 0:
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityCritical, domain,
				"Domain registration has expired",
				fmt.Sprintf("RDAP reports that %s expired on %s. An expired domain can be reclaimed by third parties (domain hijacking).", domain, expiration.UTC().Format(time.RFC3339))).
				WithEvidence(ev).WithReference("CWE-300").WithTag("registrar", "hijack", "expiry"))
		case daysLeft < 30:
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityCritical, domain,
				"Domain expires within 30 days",
				fmt.Sprintf("RDAP reports that %s expires on %s (%d day(s) left). Renew it now; expiry enables hijacking and service loss.", domain, expiration.UTC().Format(time.RFC3339), daysLeft)).
				WithEvidence(ev).WithReference("CWE-300").WithTag("registrar", "hijack", "expiry"))
		case daysLeft < 90:
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityHigh, domain,
				"Domain expires within 90 days",
				fmt.Sprintf("RDAP reports that %s expires on %s (%d day(s) left). Schedule renewal and verify auto-renew.", domain, expiration.UTC().Format(time.RFC3339), daysLeft)).
				WithEvidence(ev).WithReference("CWE-300").WithTag("registrar", "expiry"))
		}
	}

	// Pending lifecycle states (RDAP statuses arrive in several spellings,
	// e.g. "pending transfer", "pendingTransfer" or "pending-transfer").
	for _, st := range []string{"pending transfer", "pending delete", "redemption period"} {
		if statusSet[normalizeRDAPStatus(st)] {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityCritical, domain,
				"Domain is in a pending or redemption status: "+st,
				fmt.Sprintf("RDAP status includes %q for %s. The delegation can change or disappear without warning.", st, domain)).
				WithEvidence(utilities.Evidence(rdapURL, "RDAP status", statuses)).
				WithReference("CWE-300").WithTag("registrar", "hijack", "status"))
			break
		}
	}

	// Transfer and delete locks. Only evaluate when RDAP actually returned
	// statuses; an empty list is missing data, not proof that locks are absent.
	// Findings are phrased as RDAP observations because registries or thin
	// RDAP feeds may lag behind or omit client-side lock labels.
	transferLocked := statusSet["clienttransferprohibited"] || statusSet["transferprohibited"] || statusSet["servertransferprohibited"]
	deleteLocked := statusSet["clientdeleteprohibited"] || statusSet["deleteprohibited"] || statusSet["serverdeleteprohibited"]
	data["rdap_status_count"] = len(statusSet)
	if len(statusSet) == 0 {
		data["status_check"] = "no statuses returned by RDAP"
	} else {
		data["status_check"] = "evaluated"
		data["transfer_locked"] = transferLocked
		data["delete_locked"] = deleteLocked
		statusSummary := strings.Join(statuses, ", ")
		if !transferLocked {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
				"Domain transfer lock not reported by RDAP (clientTransferProhibited missing)",
				fmt.Sprintf("The RDAP status list for %s returned by %s does not include clientTransferProhibited (observed: %s). RDAP feeds can be incomplete or lag behind the registrar; verify in the registrar control panel. Without a transfer lock, registrar credentials may be sufficient to transfer the domain.", domain, rdapURL, statusSummary)).
				WithEvidence(utilities.Evidence(rdapURL, "RDAP status", statuses)).
				WithReference("CWE-300").WithTag("registrar", "hijack", "transfer").
				WithStatus("observed").WithConfidence(models.ConfidenceMedium).
				WithClassification(models.ClassificationRecommendation).WithAssetType("registrar").WithRemediation("Confirm the lock in the registrar panel and enable clientTransferProhibited to harden against unauthorized transfers."))
		}
		if !deleteLocked {
			findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
				"Domain delete lock not reported by RDAP (clientDeleteProhibited missing)",
				fmt.Sprintf("The RDAP status list for %s returned by %s does not include clientDeleteProhibited (observed: %s). RDAP feeds can be incomplete or lag behind the registrar; verify in the registrar control panel before concluding the lock is absent. A delete lock prevents accidental or malicious deletion of the registration.", domain, rdapURL, statusSummary)).
				WithEvidence(utilities.Evidence(rdapURL, "RDAP status", statuses)).
				WithReference("CWE-300").WithTag("registrar", "delete").
				WithStatus("observed").WithConfidence(models.ConfidenceMedium).
				WithClassification(models.ClassificationRecommendation).WithAssetType("registrar").WithRemediation("Confirm the lock in the registrar panel and enable clientDeleteProhibited to prevent accidental or malicious deletion."))
		}
	}

	// Nameservers.
	ns := make([]string, 0, len(doc.Nameservers))
	for _, n := range doc.Nameservers {
		if h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n.LDHName)), "."); h != "" {
			ns = append(ns, h)
		}
	}
	ns = utilities.UniqueStrings(ns)
	data["nameservers"] = ns
	if doc.SecureDNS != nil {
		data["dnssec_signed"] = doc.SecureDNS.DelegationSigned
	}

	data["findings_count"] = len(findings)
	return utilities.Result(m.Name(), target, started, findings, data), nil
}

// bootstrapRDAPURL resolves a domain's TLD to its authoritative RDAP base
// using the IANA RDAP DNS bootstrap registry.
func bootstrapRDAPURL(ctx context.Context, domain string, timeout time.Duration) (string, error) {
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(domain), "."), ".")
	if len(labels) == 0 || labels[len(labels)-1] == "" {
		return "", fmt.Errorf("cannot determine TLD for %q", domain)
	}
	tld := labels[len(labels)-1]
	res, err := utilities.HTTPGet(ctx, rdapBootstrapURL, utilities.HTTPOptions{
		Timeout:  timeout,
		Attempts: 2,
		MaxBytes: 4 << 20,
		Headers:  map[string]string{"Accept": "application/json"},
	})
	if err != nil {
		return "", err
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("RDAP bootstrap returned HTTP %d", res.StatusCode)
	}
	var boot struct {
		Services [][][]string `json:"services"`
	}
	if err := json.Unmarshal(res.Body, &boot); err != nil {
		return "", fmt.Errorf("decode RDAP bootstrap JSON: %w", err)
	}
	for _, svc := range boot.Services {
		if len(svc) < 2 {
			continue
		}
		matched := false
		for _, candidate := range svc[0] {
			if strings.EqualFold(strings.TrimSuffix(candidate, "."), tld) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		for _, base := range svc[1] {
			base = strings.TrimSpace(base)
			if base == "" {
				continue
			}
			if !strings.HasSuffix(base, "/") {
				base += "/"
			}
			return base + "domain/" + url.PathEscape(domain), nil
		}
	}
	return "", fmt.Errorf("no RDAP service found for .%s", tld)
}

// normalizeRDAPStatus canonicalizes RDAP status labels: lowercase and without
// whitespace, hyphens or underscores. RDAP registries publish both
// "clientTransferProhibited" and "client transfer prohibited".
func normalizeRDAPStatus(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '-' || r == '_' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func parseRDAPTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, fmt.Errorf("empty time")
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	return time.Parse("2006-01-02T15:04:05Z", s)
}

// vcardFN extracts the "fn" property from a jCard vcardArray.
func vcardFN(v any) string {
	arr, ok := v.([]any)
	if !ok || len(arr) < 2 {
		return ""
	}
	props, ok := arr[1].([]any)
	if !ok {
		return ""
	}
	for _, p := range props {
		prop, ok := p.([]any)
		if !ok || len(prop) < 4 {
			continue
		}
		name, _ := prop[0].(string)
		if !strings.EqualFold(name, "fn") {
			continue
		}
		if val, ok := prop[3].(string); ok && strings.TrimSpace(val) != "" {
			return strings.TrimSpace(val)
		}
	}
	return ""
}
