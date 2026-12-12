// Package tenant provides multi-tenancy and API-key auth for the SaaS. Each
// customer is a Tenant; active capabilities are gated per-tenant (see the
// ownership package — a tenant may only actively test assets it has proven it
// owns). API keys are stored only as SHA-256 hashes.
package tenant

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Plan tiers gate quotas/features (enforced elsewhere).
type Plan string

const (
	PlanFree       Plan = "free"
	PlanPro        Plan = "pro"
	PlanEnterprise Plan = "enterprise"
)

// Tenant is one customer account.
type Tenant struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Plan      Plan      `json:"plan"`
	keyHash   string    // sha256 hex of the API key; never serialized
	CreatedAt time.Time `json:"created_at"`
}

// Store holds tenants in memory (swap for sqlite via db.Store later).
type Store struct {
	mu       sync.RWMutex
	byID     map[string]*Tenant
	byKeyHsh map[string]*Tenant
}

// NewStore builds an empty tenant store.
func NewStore() *Store {
	return &Store{byID: map[string]*Tenant{}, byKeyHsh: map[string]*Tenant{}}
}

func randToken(nbytes int) string {
	b := make([]byte, nbytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// Create registers a tenant and returns the one-time plaintext API key (shown
// once, never stored). The caller must hand it to the customer immediately.
func (s *Store) Create(name string, plan Plan) (*Tenant, string, error) {
	if strings.TrimSpace(name) == "" {
		return nil, "", fmt.Errorf("tenant: name required")
	}
	if plan == "" {
		plan = PlanFree
	}
	key := "aegis_" + randToken(24)
	t := &Tenant{ID: randToken(8), Name: name, Plan: plan, keyHash: hashKey(key), CreatedAt: time.Now()}
	s.mu.Lock()
	s.byID[t.ID] = t
	s.byKeyHsh[t.keyHash] = t
	s.mu.Unlock()
	return t, key, nil
}

// Authenticate resolves a plaintext API key to its tenant in constant time.
func (s *Store) Authenticate(apiKey string) (*Tenant, bool) {
	if !strings.HasPrefix(apiKey, "aegis_") {
		return nil, false
	}
	h := hashKey(apiKey)
	s.mu.RLock()
	defer s.mu.RUnlock()
	// constant-time scan so auth time doesn't leak which key matched
	var found *Tenant
	for stored, t := range s.byKeyHsh {
		if subtle.ConstantTimeCompare([]byte(stored), []byte(h)) == 1 {
			found = t
		}
	}
	return found, found != nil
}

// Get returns a tenant by id.
func (s *Store) Get(id string) (*Tenant, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.byID[id]
	return t, ok
}
