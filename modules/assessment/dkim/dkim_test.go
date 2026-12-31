package dkim

import (
	"context"
	"encoding/base64"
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
