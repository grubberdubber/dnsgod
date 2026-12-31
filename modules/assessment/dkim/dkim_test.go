package dkim

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func TestDKIMFindsValidEd25519AndRevokedSelector(t *testing.T) {
	validKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	records := map[string][]dns.RR{
		"s1._domainkey.example.com|TXT": {
			&dns.TXT{Hdr: dns.RR_Header{Name: "s1._domainkey.example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{"v=DKIM1; k=ed25519; p=" + validKey}},
		},
		"old._domainkey.example.com|TXT": {
			&dns.TXT{Hdr: dns.RR_Header{Name: "old._domainkey.example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{"v=DKIM1; p="}},
		},
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(records)}
	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: mock, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{
		Extra: map[string]string{"dkim_selectors": "s1|old"},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	foundValid, foundRevoked := false, false
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "Ed25519") && f.Severity == models.SeverityInfo {
			foundValid = true
		}
		if strings.Contains(f.Title, "revoked/empty") && f.Severity == models.SeverityMedium {
			foundRevoked = true
		}
	}
	if !foundValid || !foundRevoked {
		t.Errorf("findings = %+v, want valid ed25519 info and revoked medium", res.Findings)
	}
	hit, _ := res.Data["selectors_hit"].(int)
	if hit != 2 {
		t.Errorf("selectors_hit = %d, want 2", hit)
	}
}

func TestDKIMRequiresScope(t *testing.T) {
	mock := &testutil.MockQuerier{}
	g, _ := scope.New([]string{"allowed.example"}, nil, false)
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: mock, Guard: g, Log: zerolog.Nop()})
	if _, err := New().Run(ctx, models.Target{Domain: "other.example"}, models.Options{}); err == nil {
		t.Fatal("expected scope error")
	}
}

func dkimRSAKeyRecord(t *testing.T, bits int) string {
	t.Helper()
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.SetBit(n, 0, 1)
	der, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n, E: 65537})
	if err != nil {
		t.Fatalf("marshal rsa key: %v", err)
	}
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
}

func TestDKIMRSAKeyHygiene(t *testing.T) {
	records := map[string][]dns.RR{
		"weak._domainkey.example.com|TXT":   {testutil.TXT("weak._domainkey.example.com", 300, dkimRSAKeyRecord(t, 512))},
		"1024._domainkey.example.com|TXT":   {testutil.TXT("1024._domainkey.example.com", 300, dkimRSAKeyRecord(t, 1024))},
		"2048._domainkey.example.com|TXT":   {testutil.TXT("2048._domainkey.example.com", 300, dkimRSAKeyRecord(t, 2048))},
		"bad64._domainkey.example.com|TXT":  {testutil.TXT("bad64._domainkey.example.com", 300, "v=DKIM1; k=rsa; p=!!!notbase64")},
		"badkey._domainkey.example.com|TXT": {testutil.TXT("badkey._domainkey.example.com", 300, "v=DKIM1; k=rsa; p=AAAA")},
		"baded._domainkey.example.com|TXT":  {testutil.TXT("baded._domainkey.example.com", 300, "v=DKIM1; k=ed25519; p=AAAA")},
		"odd._domainkey.example.com|TXT":    {testutil.TXT("odd._domainkey.example.com", 300, "v=DKIM1; k=other; p=AAAA")},
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(records)}
	g, _ := scope.New([]string{"example.com"}, nil, false)
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: mock, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{
		Extra: map[string]string{"dkim_selectors": "weak|1024|2048|bad64|badkey|baded|odd"},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	want := map[string]struct {
		title string
		sev   models.Severity
	}{
		"weak":   {"RSA key shorter than 1024 bits", models.SeverityMedium},
		"1024":   {"RSA key shorter than 2048 bits", models.SeverityLow},
		"2048":   {"DKIM selector found (RSA)", models.SeverityInfo},
		"bad64":  {"RSA public key is malformed", models.SeverityLow},
		"badkey": {"RSA public key could not be parsed", models.SeverityLow},
		"baded":  {"Ed25519 public key is malformed", models.SeverityLow},
		"odd":    {"unknown key type", models.SeverityInfo},
	}
	for _, f := range res.Findings {
		for sel, exp := range want {
			if strings.Contains(f.Title, exp.title) && strings.Contains(f.AffectedAsset, sel+"._domainkey.example.com") {
				if f.Severity != exp.sev {
					t.Errorf("%s severity = %s, want %s", sel, f.Severity, exp.sev)
				}
				delete(want, sel)
			}
		}
	}
	if len(want) > 0 {
		t.Errorf("missing findings: %+v; got %+v", want, res.Findings)
	}
}
