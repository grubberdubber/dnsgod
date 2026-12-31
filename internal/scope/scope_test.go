package scope

import "testing"

func mustGuard(t *testing.T, domains, cidrs []string, allowPrivate bool) *Guard {
	t.Helper()
	g, err := New(domains, cidrs, allowPrivate)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return g
}

func TestDomainValidation(t *testing.T) {
	g := mustGuard(t, []string{"Example.COM."}, nil, false)
	cases := []struct {
		name    string
		wantErr bool
	}{
		{"example.com", false},
		{"api.example.com", false},
		{"deep.api.example.com", false},
		{"notexample.com", true},
		{"example.com.evil.net", true},
		{"other.org", true},
		{"", true},
	}
	for _, tc := range cases {
		err := g.ValidateDomain(tc.name)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateDomain(%q) err=%v, wantErr=%v", tc.name, err, tc.wantErr)
		}
	}
}

func TestEmptyScopeDenies(t *testing.T) {
	g := mustGuard(t, nil, nil, false)
	if g.HasScope() {
		t.Fatal("empty guard must not report scope")
	}
	if err := g.ValidateDomain("example.com"); err == nil {
		t.Error("expected error for empty scope domain")
	}
	if err := g.ValidateIP("93.184.216.34"); err == nil {
		t.Error("expected error for empty scope IP")
	}
	var nilGuard *Guard
	if err := nilGuard.ValidateDomain("example.com"); err == nil {
		t.Error("expected error for nil guard")
	}
}

func TestIPValidation(t *testing.T) {
	g := mustGuard(t, []string{"example.com"}, nil, false)
	if err := g.ValidateIP("93.184.216.34"); err != nil {
		t.Errorf("public IP resolved from domain scope should be allowed: %v", err)
	}
	if err := g.ValidateIP("127.0.0.1"); err == nil {
		t.Error("loopback must be denied without allow-private")
	}
	if err := g.ValidateIP("10.0.0.5"); err == nil {
		t.Error("private IP must be denied without allow-private")
	}
	if err := g.ValidateIP("not-an-ip"); err == nil {
		t.Error("invalid IP must be rejected")
	}

	gpriv := mustGuard(t, []string{"example.com"}, nil, true)
	if err := gpriv.ValidateIP("10.0.0.5"); err != nil {
		t.Errorf("private IP should be allowed with allowPrivate: %v", err)
	}
}

func TestCIDRScope(t *testing.T) {
	g := mustGuard(t, nil, []string{"10.0.0.0/8", "192.168.1.5"}, false)
	if err := g.ValidateIP("10.1.2.3"); err != nil {
		t.Errorf("in-CIDR IP rejected: %v", err)
	}
	if err := g.ValidateIP("192.168.1.5"); err != nil {
		t.Errorf("single-IP scope rejected: %v", err)
	}
	if err := g.ValidateIP("8.8.8.8"); err == nil {
		t.Error("out-of-CIDR public IP must be denied")
	}
	if err := g.ValidateCIDR("10.1.0.0/16"); err != nil {
		t.Errorf("sub-CIDR should be allowed: %v", err)
	}
	if err := g.ValidateCIDR("172.16.0.0/16"); err == nil {
		t.Error("foreign CIDR must be denied")
	}
	if _, err := New(nil, []string{"not-a-cidr"}, false); err == nil {
		t.Error("invalid CIDR must fail New")
	}
}

func TestValidateCIDRRejectsSupernetAndOtherFamily(t *testing.T) {
	g := mustGuard(t, nil, []string{"10.1.0.0/16"}, false)
	if err := g.ValidateCIDR("10.1.2.0/24"); err != nil {
		t.Errorf("contained sub-CIDR rejected: %v", err)
	}
	if err := g.ValidateCIDR("10.0.0.0/8"); err == nil {
		t.Error("supernet of an authorized CIDR must be rejected")
	}
	if err := g.ValidateCIDR("10.1.0.0/15"); err == nil {
		t.Error("overlapping but larger CIDR must be rejected")
	}
	if err := g.ValidateCIDR("10.2.0.0/16"); err == nil {
		t.Error("disjoint CIDR must be rejected")
	}
	if err := g.ValidateCIDR("2001:db8::/32"); err == nil {
		t.Error("other address family must be rejected")
	}
}

func TestValidateTarget(t *testing.T) {
	g := mustGuard(t, []string{"example.com"}, nil, false)
	if err := g.ValidateTarget("example.com", nil, nil); err != nil {
		t.Errorf("valid target rejected: %v", err)
	}
	if err := g.ValidateTarget("evil.com", nil, nil); err == nil {
		t.Error("out-of-scope domain target must be rejected")
	}
	if err := g.ValidateTarget("", []string{"127.0.0.1"}, nil); err == nil {
		t.Error("private IP target must be rejected")
	}
}

func TestDescribe(t *testing.T) {
	g := mustGuard(t, []string{"example.com"}, []string{"10.0.0.0/8"}, false)
	if g.Describe() == "" || g.Describe() == "no scope" {
		t.Errorf("unexpected description %q", g.Describe())
	}
}
