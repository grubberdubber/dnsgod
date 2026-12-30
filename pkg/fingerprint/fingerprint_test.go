package fingerprint

import "testing"

func TestMatchCNAME(t *testing.T) {
	cases := []struct {
		target   string
		wantName string
		wantOK   bool
	}{
		{"dangling.herokuapp.com.", "Heroku", true},
		{"d1234.cloudfront.net", "AWS CloudFront", true},
		{"example.com", "", false},
		{"notherokuapp.com", "", false},
		{"mybucket.s3.amazonaws.com.", "AWS S3", true},
		{"app.github.io", "GitHub Pages", true},
		{"", "", false},
	}
	for _, tc := range cases {
		p, ok := MatchCNAME(tc.target)
		if ok != tc.wantOK {
			t.Errorf("MatchCNAME(%q) ok=%v, want %v", tc.target, ok, tc.wantOK)
			continue
		}
		if ok && p.Name != tc.wantName {
			t.Errorf("MatchCNAME(%q) = %q, want %q", tc.target, p.Name, tc.wantName)
		}
	}
}

func TestMatchVerification(t *testing.T) {
	if p, ok := MatchVerification("google-site-verification=abc123"); !ok || p != "Google" {
		t.Errorf("google verification matched %q, %v", p, ok)
	}
	if p, ok := MatchVerification("v=spf1 include:mailgun.org ~all"); !ok || p != "Mailgun" {
		t.Errorf("mailgun spf matched %q, %v", p, ok)
	}
	if _, ok := MatchVerification("v=spf1 -all"); ok {
		t.Error("plain SPF must not match a provider")
	}
}
