// Package ownership is the SaaS authorization keystone. Before any ACTIVE test
// (verify/prove against a live target), the tenant must prove it controls the
// asset — the same control commercial scanners use. Proof is a challenge token
// placed in DNS TXT (_aegis-challenge.<asset>) or at a well-known HTTP path
// (/.well-known/aegis-challenge.txt). Until an asset is verified for a tenant,
// the platform refuses to actively touch it.
//
// This is what keeps an offensive service legitimate: customers can only attack
// what they own.
package ownership

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Method is how ownership was proven.
type Method string

const (
	MethodDNS  Method = "dns-txt"
	MethodHTTP Method = "http-file"
)

const (
	dnsPrefix  = "_aegis-challenge."
	httpPath   = "/.well-known/aegis-challenge.txt"
	tokenLabel = "aegis-site-verification="
)

// Challenge is an outstanding ownership proof the tenant must publish.
type Challenge struct {
	TenantID  string    `json:"tenant_id"`
	Asset     string    `json:"asset"`
	Token     string    `json:"token"`
	DNSRecord string    `json:"dns_record"` // name to create a TXT record on
	DNSValue  string    `json:"dns_value"`  // the TXT value to publish
	HTTPURL   string    `json:"http_url"`   // alternative: serve this file with Token
	IssuedAt  time.Time `json:"issued_at"`
}

// Verified records a proven asset for a tenant.
type Verified struct {
	TenantID   string    `json:"tenant_id"`
	Asset      string    `json:"asset"`
	Method     Method    `json:"method"`
	VerifiedAt time.Time `json:"verified_at"`
}

// Registry issues challenges, verifies them, and answers IsVerified.
type Registry struct {
	mu       sync.RWMutex
	pending  map[string]Challenge // key tenantID|asset
	verified map[string]Verified  // key tenantID|asset
	http     *http.Client
	resolver *net.Resolver
}

// NewRegistry builds an empty registry.
func NewRegistry() *Registry {
	return &Registry{
		pending:  map[string]Challenge{},
		verified: map[string]Verified{},
		http:     &http.Client{Timeout: 10 * time.Second},
		resolver: net.DefaultResolver,
	}
}

func key(tenantID, asset string) string { return tenantID + "|" + strings.ToLower(asset) }

// Issue creates (or returns) a challenge the tenant must publish to prove it
// controls asset (a domain).
func (r *Registry) Issue(tenantID, asset string) (Challenge, error) {
	asset = strings.ToLower(strings.TrimSpace(asset))
	if tenantID == "" || asset == "" {
		return Challenge{}, fmt.Errorf("ownership: tenant and asset required")
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	tok := hex.EncodeToString(b)
	ch := Challenge{
		TenantID:  tenantID,
		Asset:     asset,
		Token:     tok,
		DNSRecord: dnsPrefix + asset,
		DNSValue:  tokenLabel + tok,
		HTTPURL:   "https://" + asset + httpPath,
		IssuedAt:  time.Now(),
	}
	r.mu.Lock()
	r.pending[key(tenantID, asset)] = ch
	r.mu.Unlock()
	return ch, nil
}

// Verify checks whether the tenant published the challenge via DNS or HTTP. On
// success the asset is recorded as verified and returned.
func (r *Registry) Verify(ctx context.Context, tenantID, asset string) (Verified, error) {
	asset = strings.ToLower(strings.TrimSpace(asset))
	r.mu.RLock()
	ch, ok := r.pending[key(tenantID, asset)]
	r.mu.RUnlock()
	if !ok {
		return Verified{}, fmt.Errorf("ownership: no challenge issued for %s; call Issue first", asset)
	}

	if r.checkDNS(ctx, ch) {
		return r.record(tenantID, asset, MethodDNS), nil
	}
	if r.checkHTTP(ctx, ch) {
		return r.record(tenantID, asset, MethodHTTP), nil
	}
	return Verified{}, fmt.Errorf("ownership: challenge for %s not found via DNS (%s) or HTTP (%s)", asset, ch.DNSRecord, ch.HTTPURL)
}

func (r *Registry) checkDNS(ctx context.Context, ch Challenge) bool {
	txts, err := r.resolver.LookupTXT(ctx, ch.DNSRecord)
	if err != nil {
		return false
	}
	for _, t := range txts {
		if strings.TrimSpace(t) == ch.DNSValue {
			return true
		}
	}
	return false
}

func (r *Registry) checkHTTP(ctx context.Context, ch Challenge) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ch.HTTPURL, nil)
	if err != nil {
		return false
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return strings.Contains(string(body), ch.Token)
}

func (r *Registry) record(tenantID, asset string, m Method) Verified {
	v := Verified{TenantID: tenantID, Asset: asset, Method: m, VerifiedAt: time.Now()}
	r.mu.Lock()
	r.verified[key(tenantID, asset)] = v
	delete(r.pending, key(tenantID, asset))
	r.mu.Unlock()
	return v
}

// IsVerified reports whether host (or a parent domain the tenant verified) is a
// proven asset of the tenant. Verifying "example.com" covers its subdomains,
// because controlling a domain's DNS/root is control of the namespace.
func (r *Registry) IsVerified(tenantID, host string) bool {
	host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	// exact, then walk up the labels (sub.app.example.com → app.example.com → example.com)
	labels := strings.Split(host, ".")
	for i := 0; i < len(labels); i++ {
		cand := strings.Join(labels[i:], ".")
		if _, ok := r.verified[key(tenantID, cand)]; ok {
			return true
		}
	}
	return false
}

// List returns a tenant's verified assets.
func (r *Registry) List(tenantID string) []Verified {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []Verified
	for _, v := range r.verified {
		if v.TenantID == tenantID {
			out = append(out, v)
		}
	}
	return out
}
