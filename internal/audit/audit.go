// Package audit is the discriminator stage: it hands a lead's actual code
// context to the brain (Mythologia) and asks whether the sink is realistically
// reachable with attacker-controlled input. This is what separates a real lead
// from GitHub-search noise.
//
// Crucially, audit can only raise confidence to CANDIDATE (static corroboration)
// — never to VERIFIED. The model never certifies; only internal/verify, running
// a real PoC, can promote to verified. Audit also proposes HOW to prove it.
package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/H4D3ZS/doomdsay-red/internal/brain"
	"github.com/H4D3ZS/doomdsay-red/internal/finding"
)

// LLM is the minimal brain surface audit needs (brain.Client satisfies it).
type LLM interface {
	Ask(ctx context.Context, system, user string) (string, error)
}

// Auditor runs code-review assessments.
type Auditor struct{ llm LLM }

// New builds an Auditor over the brain.
func New(llm LLM) *Auditor { return &Auditor{llm: llm} }

// Verdict is the brain's structured assessment of a lead.
type Verdict struct {
	Reachable   bool    `json:"reachable"`    // is the sink reachable with attacker input?
	Confidence  float64 `json:"confidence"`   // 0..1, model's own (advisory only)
	Reasoning   string  `json:"reasoning"`    // taint path / why
	ProofPlan   string  `json:"proof_plan"`   // how to prove it (payload/request shape)
	ExpectSig   string  `json:"expect_signal"`// the deterministic signal a PoC should produce
	FalsePos    bool    `json:"false_positive"`// model believes it's not exploitable
}

const auditSystem = brain.OperatorSystem + `

TASK: static vulnerability triage. Given a code sink and its context, judge
whether attacker-controlled input can actually REACH it and trigger the bug.
Be skeptical — most grep hits are not reachable. Reply ONLY with minified JSON:
{"reachable":bool,"confidence":0..1,"reasoning":"...","proof_plan":"...","expect_signal":"...","false_positive":bool}`

// Assess sends the lead + code context to the brain and updates the lead:
// reachable → Candidate (statically corroborated), else stays Unproven. It never
// sets Verified. The returned Verdict carries the proof plan verify will use.
func (a *Auditor) Assess(ctx context.Context, lead *finding.Lead, codeContext string) (*Verdict, error) {
	user := fmt.Sprintf("Class: %s\nLocation: %s\nHypothesis: %s\n\nCode context:\n%s",
		lead.Class, lead.Location, lead.Hypothesis, truncate(codeContext, 6000))
	raw, err := a.llm.Ask(ctx, auditSystem, user)
	if err != nil {
		return nil, fmt.Errorf("audit: brain: %w", err)
	}
	v, err := parseVerdict(raw)
	if err != nil {
		return nil, err
	}
	// The model's opinion only moves confidence to Candidate, never further.
	if v.Reachable && !v.FalsePos {
		lead.Confidence = finding.Candidate
		if strings.TrimSpace(v.ExpectSig) != "" {
			lead.Proof.ExpectSignal = v.ExpectSig // sharpen the obligation for verify
		}
		if strings.TrimSpace(v.ProofPlan) != "" {
			lead.Proof.Describe = v.ProofPlan
		}
	} else {
		lead.Confidence = finding.Unproven
	}
	return v, nil
}

// parseVerdict tolerates models that wrap JSON in prose/fences.
func parseVerdict(s string) (*Verdict, error) {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '{'); i >= 0 {
		if j := strings.LastIndexByte(s, '}'); j > i {
			s = s[i : j+1]
		}
	}
	var v Verdict
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return nil, fmt.Errorf("audit: could not parse verdict JSON: %w", err)
	}
	return &v, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "\n…[truncated]"
	}
	return s
}
