package verify

import (
	"context"
	"testing"

	"github.com/H4D3ZS/doomdsay-red/internal/finding"
	"github.com/H4D3ZS/doomdsay-red/internal/scope"
)

// fakeProver returns a fixed observed body; Active toggles scope-gating.
type fakeProver struct {
	observed string
	active   bool
}

func (f fakeProver) Active() bool { return f.active }
func (f fakeProver) Prove(_ context.Context, _ *finding.Lead) (finding.Evidence, error) {
	return finding.Evidence{Kind: finding.EvHTTP, Observed: f.observed, PoC: "GET /?x=MARKER-9f3a"}, nil
}

func leadWith(target, expect string) *finding.Lead {
	return finding.NewLead("L1", "xss", target, "/search", "reflects input",
		finding.SourceAudit, finding.ProofObligation{Kind: finding.EvHTTP, ExpectSignal: expect})
}

func scoped(t *testing.T) *scope.Guard {
	g := scope.New()
	if err := g.Set(scope.Engagement{Name: "e", Authorized: true, Allow: []scope.Rule{{Domain: "*.acme.com"}}}); err != nil {
		t.Fatalf("scope: %v", err)
	}
	return g
}

func TestMarkerPresent_Verified(t *testing.T) {
	v := New(scoped(t))
	lead := leadWith("https://app.acme.com/search", "MARKER-9f3a")
	r, err := v.Verify(context.Background(), lead, fakeProver{observed: "<b>MARKER-9f3a</b>", active: true})
	if err != nil || !r.Verified || r.Finding == nil {
		t.Fatalf("expected verified, got verified=%v reason=%s err=%v", r.Verified, r.Reason, err)
	}
	if lead.Confidence != finding.Verified {
		t.Fatalf("lead confidence = %s", lead.Confidence)
	}
}

func TestMarkerAbsent_Refuted(t *testing.T) {
	v := New(scoped(t))
	lead := leadWith("https://app.acme.com/search", "MARKER-9f3a")
	r, _ := v.Verify(context.Background(), lead, fakeProver{observed: "nothing reflected here", active: true})
	if r.Verified || lead.Confidence != finding.Refuted {
		t.Fatalf("expected refuted, got verified=%v conf=%s", r.Verified, lead.Confidence)
	}
}

func TestNoObligation_Unprovable(t *testing.T) {
	v := New(scoped(t))
	lead := leadWith("https://app.acme.com/search", "") // empty expected signal
	r, _ := v.Verify(context.Background(), lead, fakeProver{observed: "anything", active: true})
	if r.Verified || lead.Confidence != finding.Unproven {
		t.Fatalf("empty obligation must stay a lead, got conf=%s", lead.Confidence)
	}
}

func TestActiveOutOfScope_Refused(t *testing.T) {
	v := New(scoped(t))
	lead := leadWith("https://evil.example.com/x", "MARKER-9f3a")
	r, err := v.Verify(context.Background(), lead, fakeProver{observed: "MARKER-9f3a", active: true})
	if err == nil || r.Verified {
		t.Fatalf("out-of-scope active proof must be refused, got err=%v verified=%v", err, r.Verified)
	}
}

type fakeOwner struct{ ok bool }

func (f fakeOwner) IsVerified(_, _ string) bool { return f.ok }

func TestTenantOwnershipGate(t *testing.T) {
	// in scope, marker present, but ownership NOT proven -> refused
	lead := leadWith("https://app.acme.com/search", "MARKER-9f3a")
	v := NewTenant(scoped(t), fakeOwner{ok: false}, "t1")
	r, err := v.Verify(context.Background(), lead, fakeProver{observed: "MARKER-9f3a", active: true})
	if err == nil || r.Verified {
		t.Fatalf("unproven ownership must refuse active proof, got err=%v verified=%v", err, r.Verified)
	}
	// ownership proven -> promotes
	lead2 := leadWith("https://app.acme.com/search", "MARKER-9f3a")
	v2 := NewTenant(scoped(t), fakeOwner{ok: true}, "t1")
	r2, err2 := v2.Verify(context.Background(), lead2, fakeProver{observed: "MARKER-9f3a", active: true})
	if err2 != nil || !r2.Verified {
		t.Fatalf("proven ownership + marker must verify, got err=%v verified=%v", err2, r2.Verified)
	}
}
