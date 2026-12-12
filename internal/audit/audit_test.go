package audit

import (
	"context"
	"testing"

	"github.com/H4D3ZS/doomdsay-red/internal/finding"
)

type stubLLM struct{ reply string }

func (s stubLLM) Ask(context.Context, string, string) (string, error) { return s.reply, nil }

func mkLead() *finding.Lead {
	return finding.NewLead("L", "reflective-rce", "repo", "repo:app.py", "sink reachable?",
		finding.SourceIntel, finding.ProofObligation{ExpectSignal: "AEGIS-OOB-"})
}

func TestReachable_BecomesCandidate(t *testing.T) {
	a := New(stubLLM{reply: "sure: {\"reachable\":true,\"confidence\":0.8,\"reasoning\":\"taint from JSON body\",\"proof_plan\":\"POST crafted module\",\"expect_signal\":\"AEGIS-OOB-abc\",\"false_positive\":false}"})
	l := mkLead()
	v, err := a.Assess(context.Background(), l, "def invoke(req): cls=import_module(req.json['m'])")
	if err != nil || !v.Reachable {
		t.Fatalf("expected reachable verdict, err=%v", err)
	}
	if l.Confidence != finding.Candidate {
		t.Fatalf("reachable must raise to candidate, got %s", l.Confidence)
	}
	if l.Confidence == finding.Verified {
		t.Fatal("audit must NEVER set verified")
	}
	if l.Proof.ExpectSignal != "AEGIS-OOB-abc" {
		t.Fatalf("obligation not sharpened: %s", l.Proof.ExpectSignal)
	}
}

func TestFalsePositive_StaysUnproven(t *testing.T) {
	a := New(stubLLM{reply: "{\"reachable\":false,\"false_positive\":true,\"reasoning\":\"guarded by allowlist\"}"})
	l := mkLead()
	if _, err := a.Assess(context.Background(), l, "code"); err != nil {
		t.Fatal(err)
	}
	if l.Confidence != finding.Unproven {
		t.Fatalf("false positive must stay unproven, got %s", l.Confidence)
	}
}
