// Package registrar implements assessment.registrar: domain registration
// posture from RDAP (transfer lock, delete lock, expiry, status, registrar,
// DNSSEC delegation).
package registrar

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

const defaultRDAPBase = "https://rdap.org/domain/"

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

	rdapURL := strings.TrimSpace(opts.ExtraValue("rdap_url", ""))
	if rdapURL == "" {
		base := strings.TrimSpace(opts.ExtraValue("rdap_base", defaultRDAPBase))
		if !strings.HasSuffix(base, "/") {
			base += "/"
		}
		rdapURL = base + url.PathEscape(domain)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rdapURL, nil)
	if err != nil {
		return models.Result{}, fmt.Errorf("assessment.registrar: build request: %w", err)
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	client := &http.Client{Timeout: opts.TimeoutOrDefault() * 3}
	resp, err := client.Do(req)
	if err != nil {
		return models.Result{}, fmt.Errorf("assessment.registrar: RDAP request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return models.Result{}, fmt.Errorf("assessment.registrar: RDAP %s returned HTTP %d", rdapURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return models.Result{}, fmt.Errorf("assessment.registrar: read RDAP body: %w", err)
	}
	var doc rdapDomain
	if err := json.Unmarshal(body, &doc); err != nil {
		return models.Result{}, fmt.Errorf("assessment.registrar: decode RDAP JSON: %w", err)
	}

	findings := []models.Finding{}
	data := map[string]any{"rdap_url": rdapURL}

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
	data["rdap_http_status"] = resp.StatusCode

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
	transferLocked := statusSet["clienttransferprohibited"] || statusSet["transferprohibited"] || statusSet["servertransferprohibited"]
	deleteLocked := statusSet["clientdeleteprohibited"] || statusSet["deleteprohibited"] || statusSet["serverdeleteprohibited"]
	if len(statusSet) == 0 {
		data["status_check"] = "no statuses returned by RDAP"
	} else if !transferLocked {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"Domain transfer lock is not set (clientTransferProhibited missing)",
			fmt.Sprintf("RDAP status for %s does not include clientTransferProhibited. With registrar credentials an attacker can transfer the domain to another registrar.", domain)).
			WithEvidence(utilities.Evidence(rdapURL, "RDAP status", statuses)).
			WithReference("CWE-300").WithTag("registrar", "hijack", "transfer").
			WithClassification(models.ClassificationRecommendation).WithAssetType("registrar").WithRemediation("Enable clientTransferProhibited at the registrar to harden against unauthorized transfers."))
	} else {
		data["transfer_locked"] = true
	}
	if len(statusSet) > 0 && !deleteLocked {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"Domain delete lock is not set (clientDeleteProhibited missing)",
			fmt.Sprintf("RDAP status for %s does not include clientDeleteProhibited. Enabling it prevents accidental deletion of the registration.", domain)).
			WithEvidence(utilities.Evidence(rdapURL, "RDAP status", statuses)).
			WithReference("CWE-300").WithTag("registrar", "delete").
			WithClassification(models.ClassificationRecommendation).WithAssetType("registrar").WithRemediation("Enable clientDeleteProhibited at the registrar to prevent accidental or malicious deletion."))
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
