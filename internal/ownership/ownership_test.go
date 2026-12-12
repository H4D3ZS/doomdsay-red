package ownership

import "testing"

func TestIssueChallenge(t *testing.T) {
	r := NewRegistry()
	ch, err := r.Issue("t1", "Example.com")
	if err != nil || ch.Token == "" {
		t.Fatalf("issue: %v", err)
	}
	if ch.DNSRecord != "_aegis-challenge.example.com" {
		t.Fatalf("dns record = %s", ch.DNSRecord)
	}
}

func TestIsVerifiedSubdomainWalk(t *testing.T) {
	r := NewRegistry()
	r.record("t1", "example.com", MethodDNS) // verifying the domain covers subdomains

	cases := []struct {
		tenant, host string
		want         bool
	}{
		{"t1", "example.com", true},
		{"t1", "sub.app.example.com", true}, // walks up to example.com
		{"t1", "example.com.evil.com", false}, // suffix trick must NOT match
		{"t2", "example.com", false},          // other tenant
		{"t1", "notexample.com", false},
	}
	for _, c := range cases {
		if got := r.IsVerified(c.tenant, c.host); got != c.want {
			t.Errorf("IsVerified(%s,%s)=%v want %v", c.tenant, c.host, got, c.want)
		}
	}
}

func TestVerifyWithoutChallenge(t *testing.T) {
	r := NewRegistry()
	if _, err := r.Verify(nil, "t1", "nope.com"); err == nil {
		t.Fatal("verify without an issued challenge must error")
	}
}
