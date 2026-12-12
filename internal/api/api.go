// Package api exposes the offensive console as a multi-tenant REST service.
// Auth is per-tenant API keys. Read-only research (INTEL) is available to any
// authenticated tenant; active proofs (verify) require tenant-proven ownership
// of the target, enforced in internal/verify. Nothing leaves as a finding that
// was not verified.
package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/H4D3ZS/doomdsay-red/internal/artifact"
	"github.com/H4D3ZS/doomdsay-red/internal/brain"
	"github.com/H4D3ZS/doomdsay-red/internal/finding"
	"github.com/H4D3ZS/doomdsay-red/internal/intel"
	"github.com/H4D3ZS/doomdsay-red/internal/ownership"
	"github.com/H4D3ZS/doomdsay-red/internal/tenant"
)

// Server bundles the engine for HTTP exposure.
type Server struct {
	Tenants  *tenant.Store
	Owners   *ownership.Registry
	Intel    *intel.Client
	Brain    *brain.Client
	AdminKey string // env ADMIN_KEY; gates tenant provisioning

	mu       sync.Mutex
	findings map[string][]finding.Finding // per tenant (in-memory; swap for db)
	started  time.Time
}

// NewServer builds a Server with in-memory finding storage.
func NewServer(t *tenant.Store, o *ownership.Registry, in *intel.Client, b *brain.Client, adminKey string) *Server {
	return &Server{Tenants: t, Owners: o, Intel: in, Brain: b, AdminKey: adminKey,
		findings: map[string][]finding.Finding{}, started: time.Now()}
}

// Routes returns the HTTP handler.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.dashboard)
	mux.HandleFunc("/v1/healthz", s.health)
	mux.HandleFunc("/v1/tenants", s.createTenant)              // admin
	mux.HandleFunc("/v1/ownership/challenge", s.auth(s.challenge))
	mux.HandleFunc("/v1/ownership/verify", s.auth(s.verifyOwn))
	mux.HandleFunc("/v1/ownership/assets", s.auth(s.listAssets))
	mux.HandleFunc("/v1/intel/hunt", s.auth(s.intelHunt))      // read-only research
	mux.HandleFunc("/v1/chat", s.auth(s.chat))                 // talk to the analyst (Mythologia)
	mux.HandleFunc("/v1/artifacts", s.auth(s.artifacts))       // upload+analyze APK/firmware/binary
	mux.HandleFunc("/v1/findings", s.auth(s.listFindings))
	return logging(mux)
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type ctxKey string

const tenantKey ctxKey = "tenant"

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
}

// auth wraps a handler, requiring a valid tenant API key.
func (s *Server) auth(next func(http.ResponseWriter, *http.Request, *tenant.Tenant)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t, ok := s.Tenants.Authenticate(bearer(r))
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or missing API key"})
			return
		}
		next(w, r, t)
	}
}

func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { next.ServeHTTP(w, r) })
}

// ---- handlers ----

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	brainUp := false
	if s.Brain != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		brainUp = s.Brain.Health(ctx) == nil
	}
	writeJSON(w, 200, map[string]any{
		"status":     "ok",
		"uptime_s":   int(time.Since(s.started).Seconds()),
		"brain":      map[string]any{"endpoint": s.Brain.Endpoint(), "model": s.Brain.Model(), "up": brainUp},
		"github":     s.Intel.HasGitHub(),
		"catalog":    len(intel.AICatalog),
	})
}

func (s *Server) createTenant(w http.ResponseWriter, r *http.Request) {
	if s.AdminKey == "" || bearer(r) != s.AdminKey {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin key required"})
		return
	}
	var body struct {
		Name string      `json:"name"`
		Plan tenant.Plan `json:"plan"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	t, key, err := s.Tenants.Create(body.Name, body.Plan)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 201, map[string]any{"tenant": t, "api_key": key, "note": "store this key now; it is not retrievable"})
}

func (s *Server) challenge(w http.ResponseWriter, r *http.Request, t *tenant.Tenant) {
	var body struct {
		Asset string `json:"asset"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	ch, err := s.Owners.Issue(t.ID, body.Asset)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, ch)
}

func (s *Server) verifyOwn(w http.ResponseWriter, r *http.Request, t *tenant.Tenant) {
	var body struct {
		Asset string `json:"asset"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	v, err := s.Owners.Verify(ctx, t.ID, body.Asset)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, v)
}

func (s *Server) listAssets(w http.ResponseWriter, r *http.Request, t *tenant.Tenant) {
	writeJSON(w, 200, map[string]any{"assets": s.Owners.List(t.ID)})
}

func (s *Server) intelHunt(w http.ResponseWriter, r *http.Request, t *tenant.Tenant) {
	class := r.URL.Query().Get("class")
	pats := intel.ByClass(class)
	if len(pats) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown class"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	leads, err := s.Intel.HuntPattern(ctx, pats[0], 10)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"pattern": pats[0].Name, "leads": leads, "note": "leads are UNPROVEN; verify against an owned, in-scope target to produce findings"})
}

// chat relays a message to the Mythologia brain (the analyst). Target type adds
// domain context (web / mobile / iot / hardware) so advice is grounded.
func (s *Server) chat(w http.ResponseWriter, r *http.Request, t *tenant.Tenant) {
	var body struct {
		Message    string `json:"message"`
		TargetType string `json:"target_type"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if strings.TrimSpace(body.Message) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "empty message"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	sys := brain.OperatorSystem
	if dt := domainContext(body.TargetType); dt != "" {
		sys += "\n\nCurrent target domain: " + dt
	}
	reply, err := s.Brain.Ask(ctx, sys, body.Message)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "analyst offline: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]string{"reply": reply})
}

func domainContext(t string) string {
	switch t {
	case "mobile":
		return "mobile apps (Android APK / iOS IPA) — decompilation, hardcoded secrets, insecure IPC, API logic, cert pinning."
	case "iot":
		return "IoT / firmware — unpacked images, exposed services, default creds, memory-safety bugs, update integrity."
	case "hardware":
		return "hardware — exposed debug interfaces (UART/JTAG/SWD), firmware extraction, bus sniffing, secure-boot gaps."
	case "web":
		return "web apps & APIs — authz, injection, SSRF, deserialization, path traversal."
	}
	return ""
}

// artifacts analyzes an uploaded file (APK/IPA/firmware/binary) for hardcoded
// secrets, keys, tokens, and exposed endpoints — the file-based INTEL stage.
func (s *Server) artifacts(w http.ResponseWriter, r *http.Request, t *tenant.Tenant) {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<20) // 256MB cap
	f, hdr, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no file uploaded (field 'file')"})
		return
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read failed (too large?)"})
		return
	}
	hits := artifact.Scan(data)
	hi, me, inf := artifact.Summary(hits)
	writeJSON(w, 200, map[string]any{
		"filename": hdr.Filename, "size": len(data), "hits": hits,
		"summary": map[string]int{"high": hi, "medium": me, "info": inf},
	})
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request, t *tenant.Tenant) {
	s.mu.Lock()
	f := s.findings[t.ID]
	s.mu.Unlock()
	writeJSON(w, 200, map[string]any{"findings": f})
}

// RecordFinding stores a verified finding for a tenant (called by the verify
// pipeline once a lead is proven).
func (s *Server) RecordFinding(tenantID string, f finding.Finding) {
	s.mu.Lock()
	s.findings[tenantID] = append(s.findings[tenantID], f)
	s.mu.Unlock()
}
