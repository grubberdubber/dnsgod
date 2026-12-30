// Package records implements enumeration.records: configurable DNS record
// type enumeration for a domain. The record list can be overridden with
// --extra record_types=A,AAAA,MX,...
package records

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/pkg/models"
	"github.com/grubberdubber/dnsgod/pkg/utilities"
)

// Module implements enumeration.records.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (m *Module) Name() string              { return "enumeration.records" }
func (m *Module) Category() models.Category { return models.CategoryEnumeration }
func (m *Module) Mode() models.Mode         { return models.ModeAssessment }
func (m *Module) Tier() models.Tier         { return models.TierActive }
func (m *Module) Description() string {
	return "Configurable record-type enumeration (--extra record_types=A,AAAA,NS,MX,TXT,SOA,CAA,TLSA,SSHFP,HTTPS,SVCB,SPF,NAPTR,SRV)."
}

// DefaultTypes is the record list used when record_types is not specified.
var DefaultTypes = []string{"A", "AAAA", "NS", "MX", "TXT", "SOA", "CAA", "TLSA", "SSHFP", "HTTPS", "SVCB", "SPF", "NAPTR", "SRV"}

// Run queries each configured record type once and reports present records.
func (m *Module) Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error) {
	started := time.Now()
	deps, err := core.DepsFrom(ctx)
	if err != nil {
		return models.Result{}, err
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Domain)), ".")
	if domain == "" {
		return models.Result{}, fmt.Errorf("enumeration.records: domain target required")
	}
	if err := deps.Guard.ValidateDomain(domain); err != nil {
		return models.Result{}, err
	}

	types := append([]string(nil), DefaultTypes...)
	if raw := strings.TrimSpace(opts.ExtraValue("record_types", "")); raw != "" {
		types = nil
		for _, part := range strings.Split(raw, ",") {
			if p := strings.ToUpper(strings.TrimSpace(part)); p != "" {
				types = append(types, p)
			}
		}
	}

	findings := []models.Finding{}
	data := map[string]any{}
	errorsByType := map[string]string{}
	queried := 0
	for _, tname := range types {
		if err := ctx.Err(); err != nil {
			break
		}
		qtype, ok := dns.StringToType[tname]
		if !ok {
			errorsByType[tname] = "unknown record type"
			continue
		}
		queried++
		ans, qerr := deps.Resolver.Query(ctx, domain, qtype)
		if qerr != nil {
			errorsByType[tname] = qerr.Error()
			continue
		}
		if len(ans) == 0 {
			continue
		}
		vals := make([]string, 0, len(ans))
		f := models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"DNS "+tname+" records present",
			fmt.Sprintf("%s returns %d %s record(s) for %s.", domain, len(ans), tname, domain)).
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithTag("records", strings.ToLower(tname)).
			WithClassification(models.ClassificationInventory).WithAssetType("domain").WithRecordType(tname)
		for _, rr := range ans {
			vals = append(vals, rr.String())
			f = f.WithEvidence(utilities.Evidence(domain, tname, rr.String()))
		}
		data[tname] = vals
		findings = append(findings, f)
	}
	if queried > 0 && len(findings) == 0 && len(errorsByType) == 0 {
		findings = append(findings, models.NewFinding(m.Name(), m.Category(), models.SeverityInfo, domain,
			"No records returned for the configured record types",
			fmt.Sprintf("None of the configured record types (%s) returned records for %s.", strings.Join(types, ", "), domain)).
			WithStatus("observed").WithConfidence(models.ConfidenceHigh).
			WithTag("records").
			WithClassification(models.ClassificationInventory).WithAssetType("domain"))
	}
	if len(errorsByType) > 0 {
		data["errors"] = errorsByType
	}
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	data["types_queried"] = queried
	data["types"] = types
	return utilities.Result(m.Name(), target, started, findings, data), nil
}
