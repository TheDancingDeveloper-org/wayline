package plugin

import "testing"

func TestParseTarget(t *testing.T) {
	ok := map[string][2]string{
		"203.0.113.9":            {"203.0.113.9", ScopeIP},
		"203.0.113.9/32":         {"203.0.113.9", ScopeIP},
		"203.0.113.77/24":        {"203.0.113.0/24", ScopeCIDR},
		"::ffff:203.0.113.9":     {"203.0.113.9", ScopeIP},
		"2001:db8::1":            {"2001:db8::1", ScopeIP},
		"2001:db8:1:2::9/48":     {"2001:db8:1::/48", ScopeCIDR},
		"2001:db8::1/128":        {"2001:db8::1", ScopeIP},
		"::ffff:203.0.113.0/120": {"203.0.113.0/24", ScopeCIDR},
	}
	if got, _, err := ParseTarget("\t203.0.113.9 \n"); err != nil || got != "203.0.113.9" {
		t.Errorf("whitespace not trimmed: %q %v", got, err)
	}
	for in, want := range ok {
		got, scope, err := ParseTarget(in)
		if err != nil || got != want[0] || scope != want[1] {
			t.Errorf("ParseTarget(%q) = %q %q %v; want %v", in, got, scope, err, want)
		}
	}
	for _, in := range []string{"", "  ", "nope", "1.2.3", "1.2.3.4/33", "1.2.3.4/x", "::ffff:0:0/32", "1.2.3.4/-1"} {
		if got, _, err := ParseTarget(in); err == nil {
			t.Errorf("ParseTarget(%q) = %q; want error", in, got)
		}
	}
}

func TestSafeExternalURL(t *testing.T) {
	for _, u := range []string{"https://x.example/a", "http://x.example"} {
		if !SafeExternalURL(u) {
			t.Errorf("%q refused", u)
		}
	}
	for _, u := range []string{"", "javascript:alert(1)", "ftp://x", "https://u:p@x.example", "//x", "https:///a", "x.example"} {
		if SafeExternalURL(u) {
			t.Errorf("%q accepted", u)
		}
	}
}
