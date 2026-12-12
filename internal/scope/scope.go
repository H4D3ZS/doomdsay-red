// Package scope is the console's authorization boundary. Every ACTIVE module
// (anything that touches a target — recon probes, hunt runners, exploit
// validation) must call Guard before it fires. Out-of-scope targets are
// refused and audited. This is what keeps the console a professional,
// authorized-engagement tool rather than an indiscriminate one.
//
// A scope is an allowlist of hosts / domains (incl. wildcards) / IPs / CIDRs,
// plus an optional denylist that always wins. Nothing is in scope by default:
// an empty or unloaded scope refuses everything.
package scope

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Rule matches a target. Exactly one shape is set per rule.
type Rule struct {
	Domain string `json:"domain,omitempty"` // "example.com" or wildcard "*.example.com"
	IP     string `json:"ip,omitempty"`     // "203.0.113.4"
	CIDR   string `json:"cidr,omitempty"`   // "10.0.0.0/8"
}

// Engagement is a named, operator-authorized scope.
type Engagement struct {
	Name       string `json:"name"`
	Authorized bool   `json:"authorized"` // operator attests they may test this scope
	Allow      []Rule `json:"allow"`
	Deny       []Rule `json:"deny"`
}

// Decision records why a target was allowed or refused (for the audit log).
type Decision struct {
	Target     string    `json:"target"`
	Host       string    `json:"host"`
	Allowed    bool      `json:"allowed"`
	Reason     string    `json:"reason"`
	Engagement string    `json:"engagement"`
	At         time.Time `json:"at"`
}

// Guard holds the active engagement and an in-memory audit trail.
type Guard struct {
	mu    sync.RWMutex
	eng   Engagement
	audit []Decision
}

// New returns an empty Guard. Until Load/Set is called it refuses every target.
func New() *Guard { return &Guard{} }

// Load reads an engagement from a JSON file (configs/scope.json).
func (g *Guard) Load(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var e Engagement
	if err := json.Unmarshal(b, &e); err != nil {
		return fmt.Errorf("scope: parse %s: %w", path, err)
	}
	return g.Set(e)
}

// Set installs an engagement. It must be explicitly authorized and non-empty.
func (g *Guard) Set(e Engagement) error {
	if !e.Authorized {
		return fmt.Errorf("scope: engagement %q not marked authorized; refusing to load", e.Name)
	}
	if len(e.Allow) == 0 {
		return fmt.Errorf("scope: engagement %q has no allow rules; refusing to load", e.Name)
	}
	g.mu.Lock()
	g.eng = e
	g.mu.Unlock()
	return nil
}

// Active reports the loaded engagement name (empty if none).
func (g *Guard) Active() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.eng.Name
}

// Check decides whether target is in scope, recording the decision. target may
// be a URL, host:port, bare host, or IP.
func (g *Guard) Check(target string) Decision {
	host := normalizeHost(target)
	g.mu.Lock()
	defer g.mu.Unlock()

	d := Decision{Target: target, Host: host, Engagement: g.eng.Name, At: time.Now()}
	switch {
	case g.eng.Name == "" || !g.eng.Authorized:
		d.Reason = "no authorized engagement loaded"
	case host == "":
		d.Reason = "could not parse a host from target"
	default:
		if r, ok := matchAny(host, g.eng.Deny); ok {
			d.Reason = "explicitly denied by rule " + r
		} else if r, ok := matchAny(host, g.eng.Allow); ok {
			d.Allowed, d.Reason = true, "in scope via rule "+r
		} else {
			d.Reason = "not covered by any allow rule"
		}
	}
	g.audit = append(g.audit, d)
	if len(g.audit) > 1000 {
		g.audit = g.audit[len(g.audit)-1000:]
	}
	return d
}

// Guarded is the one-line gate for active modules:
//
//	if err := guard.Guarded(target); err != nil { return err }
func (g *Guard) Guarded(target string) error {
	if d := g.Check(target); !d.Allowed {
		return fmt.Errorf("scope: refused %q: %s", target, d.Reason)
	}
	return nil
}

// Audit returns a copy of the recent decision log (for the OPS panel).
func (g *Guard) Audit() []Decision {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]Decision, len(g.audit))
	copy(out, g.audit)
	return out
}

// normalizeHost extracts a bare hostname/IP from a URL, host:port, or bare host.
func normalizeHost(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil && u.Host != "" {
			t = u.Host
		}
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		t = h
	}
	return strings.ToLower(strings.Trim(t, "."))
}

// matchAny returns the first matching rule's string form, if any.
func matchAny(host string, rules []Rule) (string, bool) {
	ip := net.ParseIP(host)
	for _, r := range rules {
		switch {
		case r.Domain != "":
			if matchDomain(host, strings.ToLower(r.Domain)) {
				return "domain:" + r.Domain, true
			}
		case r.IP != "":
			if ip != nil && ip.Equal(net.ParseIP(r.IP)) {
				return "ip:" + r.IP, true
			}
		case r.CIDR != "":
			if _, nw, err := net.ParseCIDR(r.CIDR); err == nil && ip != nil && nw.Contains(ip) {
				return "cidr:" + r.CIDR, true
			}
		}
	}
	return "", false
}

// matchDomain supports exact ("example.com") and wildcard ("*.example.com",
// which also matches the apex).
func matchDomain(host, rule string) bool {
	if strings.HasPrefix(rule, "*.") {
		base := rule[2:]
		return host == base || strings.HasSuffix(host, "."+base)
	}
	return host == rule
}
