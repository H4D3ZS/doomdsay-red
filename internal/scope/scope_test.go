package scope

import "testing"

func authorized() Engagement {
	return Engagement{
		Name:       "acme-bbp",
		Authorized: true,
		Allow:      []Rule{{Domain: "*.acme.com"}, {CIDR: "203.0.113.0/24"}},
		Deny:       []Rule{{Domain: "admin.acme.com"}},
	}
}

func TestEmptyGuardRefusesEverything(t *testing.T) {
	g := New()
	if err := g.Guarded("https://acme.com"); err == nil {
		t.Fatal("empty guard must refuse all targets")
	}
}

func TestUnauthorizedEngagementRejected(t *testing.T) {
	e := authorized()
	e.Authorized = false
	if err := New().Set(e); err == nil {
		t.Fatal("unauthorized engagement must not load")
	}
}

func TestInScopeAndOutOfScope(t *testing.T) {
	g := New()
	if err := g.Set(authorized()); err != nil {
		t.Fatalf("load: %v", err)
	}
	cases := []struct {
		target string
		want   bool
	}{
		{"https://app.acme.com/login", true},     // wildcard subdomain
		{"acme.com", true},                        // wildcard matches apex
		{"https://admin.acme.com", false},         // deny always wins
		{"203.0.113.9:8443", true},                // CIDR match w/ port
		{"8.8.8.8", false},                        // outside allow
		{"https://acme.com.evil.com", false},      // suffix-trick must not match
	}
	for _, c := range cases {
		got := g.Guarded(c.target) == nil
		if got != c.want {
			t.Errorf("%s: allowed=%v want %v", c.target, got, c.want)
		}
	}
}
