package registry

import (
	"testing"

	"github.com/grubberdubber/dnsgod/internal/engine"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func TestRegistryContainsNewModules(t *testing.T) {
	reg, err := New()
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	all := reg.List()
	if len(all) != 53 {
		t.Errorf("module count = %d, want 53", len(all))
	}
	want := []string{
		"enumeration.srv", "enumeration.nsec3", "enumeration.hygiene", "enumeration.wildcard",
		"enumeration.dnssd", "enumeration.records",
		"protocol.edns", "protocol.https", "protocol.mdns", "protocol.llmnr", "protocol.nat64",
		"assessment.cname_chain",
		"assessment.dane", "assessment.mail",
		"enumeration.passive_sources", "intelligence.typosquat",
		"protocol.nbtns", "attacks.dns_tunnel", "attacks.dynamic_update", "assessment.resolver_bench", "assessment.cache_snoop", "protocol.server_fingerprint", "assessment.dkim", "assessment.dnssec_hygiene", "assessment.soa_hygiene", "assessment.spf_chain",
		"assessment.delegation", "assessment.caa", "assessment.registrar", "assessment.amplification",
	}
	got := map[string]bool{}
	for _, m := range all {
		got[m.Name()] = true
	}
	for _, name := range want {
		if !got[name] {
			t.Errorf("module %q is not registered", name)
		}
	}
}

func TestProfilesGateAttackModules(t *testing.T) {
	reg, err := New()
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	for _, profile := range []string{"passive", "active", "deep", "custom"} {
		mods, err := engine.Select(reg, profile, nil)
		if err != nil {
			t.Fatalf("select %s: %v", profile, err)
		}
		for _, m := range mods {
			if m.Mode() == models.ModeControlledAttack {
				t.Errorf("profile %s selected controlled-attack module %s", profile, m.Name())
			}
		}
	}
	attackMods, err := engine.Select(reg, "attack", nil)
	if err != nil {
		t.Fatalf("select attack: %v", err)
	}
	controlled := 0
	for _, m := range attackMods {
		if m.Mode() == models.ModeControlledAttack {
			controlled++
		}
	}
	if controlled != 6 {
		t.Errorf("attack profile controlled modules = %d, want 6", controlled)
	}
	passive, _ := engine.Select(reg, "passive", nil)
	for _, m := range passive {
		if m.Tier() != models.TierPassive {
			t.Errorf("passive profile selected non-passive module %s (%s)", m.Name(), m.Tier())
		}
	}
}
