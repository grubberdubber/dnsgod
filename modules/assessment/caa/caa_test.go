package caa

import (
	"context"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func testCtx(t *testing.T, mock *testutil.MockQuerier) context.Context {
	t.Helper()
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return core.WithDeps(context.Background(), core.Deps{Resolver: mock, Guard: g, Log: zerolog.Nop()})
}

func caaRR(flag uint8, tag, value string) *dns.CAA {
	return &dns.CAA{
		Hdr:   dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 300},
		Flag:  flag,
		Tag:   tag,
		Value: value,
	}
}

func hasTitle(rs models.Result, sub string) *models.Finding {
	for i := range rs.Findings {
		if strings.Contains(rs.Findings[i].Title, sub) {
			return &rs.Findings[i]
		}
	}
	return nil
}

func TestCAAMissing(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{})}
	res, err := (&Module{}).Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	f := hasTitle(res, "CAA record missing")
	if f == nil || f.Severity != models.SeverityLow {
		t.Errorf("expected low missing CAA finding, got %+v", res.Findings)
	}
	if res.Data["has_issue"] != false {
		t.Errorf("has_issue = %v", res.Data["has_issue"])
	}
}

func TestCAAProhibitAndNoIodef(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|CAA": {caaRR(0, "issue", ";")},
	})}
	res, err := (&Module{}).Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if f := hasTitle(res, "prohibits public certificate issuance"); f == nil || f.Severity != models.SeverityInfo {
		t.Errorf("expected info prohibit finding, got %+v", res.Findings)
	}
	if f := hasTitle(res, "iodef"); f == nil || f.Severity != models.SeverityLow {
		t.Errorf("expected low iodef finding, got %+v", res.Findings)
	}
}

func TestCAAPolicyAndCriticalUnknownTag(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|CAA": {
			caaRR(0, "issue", "letsencrypt.org"),
			caaRR(0, "issuewild", ";"),
			caaRR(0, "iodef", "mailto:security@example.com"),
			caaRR(128, "futuretag", "value"),
		},
	})}
	res, err := (&Module{}).Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if f := hasTitle(res, "critical flag"); f == nil || f.Severity != models.SeverityMedium {
		t.Errorf("expected medium critical-flag finding, got %+v", res.Findings)
	}
	if f := hasTitle(res, "prohibits wildcard"); f == nil || f.Severity != models.SeverityInfo {
		t.Errorf("expected info issuewild prohibit finding, got %+v", res.Findings)
	}
	if f := hasTitle(res, "iodef"); f != nil {
		t.Errorf("unexpected iodef finding when iodef is present: %s", f.Title)
	}
	issuers, _ := res.Data["issuers"].([]string)
	if len(issuers) != 1 || issuers[0] != "letsencrypt.org" {
		t.Errorf("issuers = %v", res.Data["issuers"])
	}
}

func TestCAANoIssueTag(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|CAA": {caaRR(0, "iodef", "mailto:security@example.com")},
	})}
	res, err := (&Module{}).Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if f := hasTitle(res, "does not restrict certificate issuance"); f == nil || f.Severity != models.SeverityMedium {
		t.Errorf("expected medium no-issue finding, got %+v", res.Findings)
	}
}

func TestCAAQueryErrorIsNotReportedAsMissing(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.FailHandler(context.DeadlineExceeded)}
	res, err := (&Module{}).Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{})
	if err == nil {
		t.Fatalf("expected query error, got result %+v", res)
	}
	if hasTitle(res, "CAA record missing") != nil {
		t.Errorf("query failure must not create a missing-CAA finding: %+v", res.Findings)
	}
}
