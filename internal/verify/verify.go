// Package verify is the anti-slop gate. It takes a Lead (a model hypothesis or
// scanner hit) and promotes it to a VERIFIED finding only when an *executed*
// Prover surfaces the lead's pre-declared deterministic signal in the real
// observed bytes. Key invariants:
//
//   - The brain never verifies. A Prover is an executor (HTTP replay, fuzz
//     runner, OOB collector) — never a language model. "The model thinks X"
//     cannot become "X is proven".
//   - No expected signal, no verification. A lead with an empty ProofObligation
//     can never be promoted.
//   - Active proofs are scope-gated. Anything that touches a target passes the
//     scope.Guard first, or it is refused and audited.
package verify

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/H4D3ZS/doomdsay-red/internal/finding"
	"github.com/H4D3ZS/doomdsay-red/internal/scope"
)

// Prover executes a lead's proof-of-concept against its target and returns the
// evidence it captured. It is deliberately NOT the brain: implementations run
// real requests/inputs and report what actually came back. A Prover should set
// Evidence.Observed to the ground-truth bytes and Evidence.Signal to the marker
// it detected (or leave Signal empty if it detected nothing).
type Prover interface {
	Prove(ctx context.Context, lead *finding.Lead) (finding.Evidence, error)
	// Active reports whether this prover touches the target over the network
	// (and therefore must be scope-gated). Static/offline provers return false.
	Active() bool
}

// Authorizer answers whether a tenant has proven ownership of a host. The
// ownership.Registry satisfies this. In the SaaS, active proofs require BOTH
// engagement scope AND proven ownership, so a customer can only attack assets
// it controls.
type Authorizer interface {
	IsVerified(tenantID, host string) bool
}

// Verifier is the promotion gate.
type Verifier struct {
	guard  *scope.Guard
	owner  Authorizer // optional; when set, active proofs also require proven ownership
	tenant string     // the tenant the owner check is scoped to
}

// New builds a single-operator Verifier (scope only — no SaaS ownership gate).
func New(g *scope.Guard) *Verifier { return &Verifier{guard: g} }

// NewTenant builds a SaaS Verifier: active proofs require engagement scope AND
// tenant-proven ownership of the target host.
func NewTenant(g *scope.Guard, owner Authorizer, tenantID string) *Verifier {
	return &Verifier{guard: g, owner: owner, tenant: tenantID}
}

// hostOf extracts a bare host from a URL / host:port / bare host.
func hostOf(target string) string {
	t := strings.TrimSpace(target)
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

// Result is the outcome of a verification attempt.
type Result struct {
	Finding  *finding.Finding // non-nil only when Verified
	Lead     *finding.Lead    // always returned; Confidence updated in place
	Verified bool
	Reason   string
}

// Verify attempts to prove a lead. It mutates lead.Confidence to Verified or
// Refuted and, on success, returns a Finding carrying the captured evidence.
func (v *Verifier) Verify(ctx context.Context, lead *finding.Lead, p Prover) (Result, error) {
	// 1. A lead with no pre-declared expected signal is unprovable by design.
	expect := strings.TrimSpace(lead.Proof.ExpectSignal)
	if expect == "" {
		lead.Confidence = finding.Unproven
		return Result{Lead: lead, Reason: "no proof obligation: expected signal is empty"}, nil
	}

	// 2. Active proofs must be in scope AND (SaaS) target-owned by the tenant.
	if p.Active() {
		if err := v.guard.Guarded(lead.Target); err != nil {
			lead.Confidence = finding.Unproven
			return Result{Lead: lead, Reason: err.Error()}, err
		}
		if v.owner != nil && !v.owner.IsVerified(v.tenant, hostOf(lead.Target)) {
			lead.Confidence = finding.Unproven
			err := fmt.Errorf("ownership: tenant %q has not proven ownership of %s", v.tenant, hostOf(lead.Target))
			return Result{Lead: lead, Reason: err.Error()}, err
		}
	}

	// 3. Execute the PoC and capture ground truth.
	ev, err := p.Prove(ctx, lead)
	if err != nil {
		lead.Confidence = finding.Unproven
		return Result{Lead: lead, Reason: "prover error: " + err.Error()}, err
	}

	// 4. Ground-truth check: the expected signal must literally appear in what
	//    was observed. The prover's own Signal field is advisory; the Observed
	//    bytes are the authority. This is what stops a buggy/optimistic prover
	//    (or a hallucinated lead) from rubber-stamping itself.
	if ev.Observed == "" || !strings.Contains(ev.Observed, expect) {
		lead.Confidence = finding.Refuted
		return Result{Lead: lead, Reason: fmt.Sprintf("expected signal %q not present in observed result", expect)}, nil
	}

	// 5. Promote.
	ev.Signal = expect
	if ev.CapturedAt.IsZero() {
		ev.CapturedAt = time.Now()
	}
	lead.Confidence = finding.Verified
	f := &finding.Finding{Lead: *lead, Evidence: ev, VerifiedAt: time.Now()}
	return Result{Finding: f, Lead: lead, Verified: true, Reason: "verified: expected signal observed"}, nil
}
