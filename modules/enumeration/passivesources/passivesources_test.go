package passivesources

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func TestPassiveSourcesAggregatesAndIsolatesFailures(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/ht"):
			_, _ = w.Write([]byte("www.example.com,203.0.113.1\n*.api.example.com,203.0.113.2\nevil.other.com,203.0.113.3\n"))
		case strings.HasPrefix(r.URL.Path, "/anubis"):
			_, _ = w.Write([]byte(`["mail.example.com","www.example.com"]`))
		case strings.HasPrefix(r.URL.Path, "/urlscan"):
			http.Error(w, "down", http.StatusBadGateway)
		case strings.HasPrefix(r.URL.Path, "/wayback"):
			_, _ = w.Write([]byte(`[["original"],["http://www.example.com/a"],["https://blog.example.com/post"],["https://evil.other.com/x"]]`))
		case strings.HasPrefix(r.URL.Path, "/otx/"):
			_, _ = w.Write([]byte(`{"passive_dns":[{"hostname":"otx.example.com"},{"hostname":"www.example.com"}]}`))
		case strings.HasPrefix(r.URL.Path, "/chaos/"):
			if r.Header.Get("Authorization") != "secret-key" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"subdomains":["chaos","api.example.com"]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	oldHT, oldAn, oldUS, oldWB, oldOTX, oldChaos := hackerTargetURL, anubisURL, urlscanURL, waybackURL, otxURL, chaosURL
	hackerTargetURL = server.URL + "/ht?q="
	anubisURL = server.URL + "/anubis/"
	urlscanURL = server.URL + "/urlscan/?q="
	waybackURL = server.URL + "/wayback?url="
	otxURL = server.URL + "/otx/"
	chaosURL = server.URL + "/chaos/"
	t.Cleanup(func() {
		hackerTargetURL, anubisURL, urlscanURL, waybackURL, otxURL, chaosURL = oldHT, oldAn, oldUS, oldWB, oldOTX, oldChaos
	})

	g, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	ctx := core.WithDeps(context.Background(), core.Deps{Resolver: &testutil.MockQuerier{}, Guard: g, Log: zerolog.Nop()})
	res, err := New().Run(ctx, models.Target{Domain: "example.com"}, models.Options{Extra: map[string]string{"chaos_api_key": "secret-key"}})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "urlscan") {
		t.Errorf("warnings = %v, want urlscan failure", res.Warnings)
	}
	subs, _ := res.Data["subdomains"].([]string)
	if strings.Join(subs, ",") != "api.example.com,blog.example.com,chaos.example.com,mail.example.com,otx.example.com,www.example.com" {
		t.Errorf("subdomains = %v", subs)
	}
	queried, _ := res.Data["queried_sources"].([]string)
	if strings.Join(queried, ",") != "hackertarget,anubis,urlscan,wayback,otx,chaos" {
		t.Errorf("queried_sources = %v", queried)
	}
	if len(res.Findings) != 1 || res.Findings[0].EffectiveClassification() != models.ClassificationInventory {
		t.Errorf("findings = %+v, want one inventory finding", res.Findings)
	}
	bySource, _ := res.Data["by_source"].(map[string][]string)
	if len(bySource["hackertarget"]) != 2 || len(bySource["anubis"]) != 2 || len(bySource["wayback"]) != 2 || len(bySource["otx"]) != 2 || len(bySource["chaos"]) != 2 {
		t.Errorf("by_source = %+v", bySource)
	}
}
