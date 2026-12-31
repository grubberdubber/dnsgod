// Package caa implements assessment.caa: Certification Authority Authorization
// (RFC 8659) assessment for certificate issuance control.
package caa

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements assessment.caa.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "assessment.caa" }
func (m *Module) Category() models.Category { return models.CategoryAssessment }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "CAA (Certificate Authority Authorization) assessment: missing policy, unrestricted issuance, critical unknown tags and iodef reporting."
}

// Run evaluates the CAA policy of the domain apex.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("assessment.caa: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	findings := []models.Finding{}
	data := map[string]any{}

	ans, qerr := deps.Resolver.Query(ctx, domain, dns.TypeCAA)
	if qerr != nil {
		return models.Result{}, fmt.Errorf("assessment.caa: CAA query failed: %w", qerr)
	}
	var records []*dns.CAA
	for _, rr := range ans {
		if c, ok := rr.(*dns.CAA); ok {
			records = append(records, c)
		}
	}
	rrStrings := make([]string, 0, len(records))
	for _, c := range records {
		rrStrings = append(rrStrings, c.String())
	}
	data["caa"] = rrStrings
	data["count"] = len(records)

	if len(records) == 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"CAA record missing",
			fmt.Sprintf("%s publishes no CAA record. Any public CA may issue certificates for this domain. A restrictive CAA policy limits mis-issuance.", domain)).
			WithEvidence(utilities.Evidence(domain, "CAA", "no CAA records returned")).
			WithReference("RFC 8659", "CWE-295").WithTag("caa", "tls", "certificates").
			WithClassification(models.ClassificationRecommendation).WithAssetType("domain").WithRecordType("CAA"))
		data["issuers"] = []string{}
		data["has_issue"] = false
		data["has_issuewild"] = false
		data["has_iodef"] = false
		return utilities.Result(m.Name(), target, started, findings, data), nil
	}

	hasIssue := false
	hasIssueWild := false
	hasIOdef := false
	issueValues := []string{}
	issueWildValues := []string{}
	issuers := []string{}
	var unknownCritical []string

	for _, c := range records {
		tag := strings.ToLower(strings.TrimSpace(c.Tag))
		val := strings.TrimSpace(c.Value)
		switch tag {
		case "issue":
			hasIssue = true
			issueValues = append(issueValues, val)
			if val != "" && val != ";" {
				issuer := strings.Fields(val)[0]
				issuers = append(issuers, issuer)
			}
		case "issuewild":
			hasIssueWild = true
			issueWildValues = append(issueWildValues, val)
			if val != "" && val != ";" {
				issuer := strings.Fields(val)[0]
				issuers = append(issuers, issuer)
			}
		case "iodef":
			hasIOdef = true
		}
		if c.Flag&128 != 0 && tag != "issue" && tag != "issuewild" && tag != "iodef" && tag != "contactemail" && tag != "contactphone" && tag != "issuemail" {
			unknownCritical = append(unknownCritical, c.Tag+"="+val)
		}
	}
	issuers = utilities.UniqueStrings(issuers)
	data["issuers"] = issuers
	data["has_issue"] = hasIssue
	data["has_issuewild"] = hasIssueWild
	data["has_iodef"] = hasIOdef
	data["issue_values"] = issueValues
	data["issuewild_values"] = issueWildValues

	if len(unknownCritical) > 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"CAA record sets the critical flag on an unknown tag",
			fmt.Sprintf("CAA record(s) %s have the critical flag (128) with a tag CAs may not understand. CAs that do not recognize the tag must refuse issuance for the domain.", strings.Join(unknownCritical, ", "))).
			WithEvidence(utilities.Evidence(domain, "CAA", rrStrings)).
			WithReference("RFC 8659", "CWE-295").WithTag("caa", "tls"))
	}

	if !hasIssue && !hasIssueWild {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityMedium, domain,
			"CAA policy does not restrict certificate issuance",
			fmt.Sprintf("%s publishes CAA records but no issue or issuewild property. Any public CA may still issue certificates for the domain.", domain)).
			WithEvidence(utilities.Evidence(domain, "CAA", rrStrings)).
			WithReference("RFC 8659", "CWE-295").WithTag("caa", "tls"))
	} else if hasIssue && allProhibit(issueValues) {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"CAA prohibits public certificate issuance (issue \";\")",
			fmt.Sprintf("%s publishes issue \";\", which forbids publicly trusted CAs from issuing certificates for the domain.", domain)).
			WithEvidence(utilities.Evidence(domain, "CAA", rrStrings)).
			WithReference("RFC 8659").WithTag("caa", "tls"))
	}
	if hasIssueWild && allProhibit(issueWildValues) {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"CAA prohibits wildcard certificate issuance (issuewild \";\")",
			fmt.Sprintf("%s publishes issuewild \";\", so publicly trusted CAs cannot issue wildcard certificates for the domain.", domain)).
			WithEvidence(utilities.Evidence(domain, "CAA", rrStrings)).
			WithReference("RFC 8659").WithTag("caa", "tls", "wildcard"))
	}

	if !hasIOdef {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityLow, domain,
			"CAA has no iodef reporting address",
			fmt.Sprintf("%s has CAA records but no iodef property. The domain owner cannot receive reports of unauthorized certificate issuance attempts.", domain)).
			WithEvidence(utilities.Evidence(domain, "CAA", rrStrings)).
			WithReference("RFC 8659").WithTag("caa", "tls"))
	}

	return utilities.Result(m.Name(), target, started, findings, data), nil
}

// allProhibit reports whether every issue value forbids issuance (empty or ";").
func allProhibit(values []string) bool {
	if len(values) == 0 {
		return false
	}
	for _, v := range values {
		if strings.TrimSpace(v) != ";" && strings.TrimSpace(v) != "" {
			return false
		}
	}
	return true
}
