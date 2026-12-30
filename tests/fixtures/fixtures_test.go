// Package fixtures validates the local mock DNS zone fixtures used by tests.
package fixtures

import (
	"context"
	"testing"

	"github.com/miekg/dns"

	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
)

func TestStaticHandlerFixture(t *testing.T) {
	records := map[string][]dns.RR{
		"example.test|A":          {testutil.A("example.test", "203.0.113.10", 300)},
		"example.test|TXT":        {testutil.TXT("example.test", 300, "v=spf1 -all")},
		"_dmarc.example.test|TXT": {testutil.TXT("_dmarc.example.test", 300, "v=DMARC1; p=reject")},
	}
	mock := &testutil.MockQuerier{Handler: testutil.StaticHandler(records)}

	ans, err := mock.Query(context.Background(), "example.test", dns.TypeA)
	if err != nil {
		t.Fatalf("A query: %v", err)
	}
	if len(ans) != 1 || ans[0].(*dns.A).A.String() != "203.0.113.10" {
		t.Fatalf("unexpected A answer: %v", ans)
	}

	txts, err := mock.Query(context.Background(), "example.test", dns.TypeTXT)
	if err != nil {
		t.Fatalf("TXT query: %v", err)
	}
	if len(txts) != 1 {
		t.Fatalf("unexpected TXT answer: %v", txts)
	}

	// Unlisted name must produce NXDOMAIN (empty answer, no transport error).
	missing, err := mock.Query(context.Background(), "missing.example.test", dns.TypeA)
	if err != nil {
		t.Fatalf("missing query: %v", err)
	}
	if len(missing) != 0 {
		t.Fatalf("expected empty answer for NXDOMAIN, got %v", missing)
	}
}
