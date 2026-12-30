package records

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

func testCtx(t *testing.T, m *testutil.MockQuerier) context.Context {
	t.Helper()
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return core.WithDeps(context.Background(), core.Deps{Resolver: m, Guard: g, Log: zerolog.Nop()})
}

func TestRecordsCustomTypeList(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{
		"example.com|MX":  {&dns.MX{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 300}, Preference: 10, Mx: "mail.example.com."}},
		"example.com|TXT": {testutil.TXT("example.com", 300, "v=spf1 -all")},
		"example.com|SOA": {testutil.SOA("example.com", "ns1.example.com", "hostmaster.example.com")},
	})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{Extra: map[string]string{"record_types": "MX,TXT"}})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(res.Findings), res.Findings)
	}
	got := map[string]bool{}
	for _, f := range res.Findings {
		got[f.Title] = true
		if f.Severity != models.SeverityInfo || f.Status != "observed" {
			t.Errorf("record finding should be info/observed: %+v", f)
		}
	}
	if !got["DNS MX records present"] || !got["DNS TXT records present"] {
		t.Errorf("unexpected titles: %+v", got)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "SOA") {
			t.Errorf("SOA must not be queried when record_types=MX,TXT")
		}
	}
}

func TestRecordsUnknownTypeRecorded(t *testing.T) {
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(map[string][]dns.RR{})}
	res, err := New().Run(testCtx(t, mock), models.Target{Domain: "example.com"}, models.Options{Extra: map[string]string{"record_types": "BOGUS"}})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	errs, _ := res.Data["errors"].(map[string]string)
	if errs["BOGUS"] == "" {
		t.Errorf("expected unknown type error in data: %+v", res.Data)
	}
}
