// Package finding models the console's unit of work on the path from an AI
// hypothesis to a proven, reportable vulnerability. The whole point of the
// console is to refuse "AI slop": a model opinion is a LEAD, never a finding.
// A lead becomes a VERIFIED finding only when the verify package executes its
// proof obligation and captures deterministic evidence.
package finding

import "time"

// Confidence is the trust tier of a lead/finding. Only Verified is reportable.
type Confidence string

const (
	// Unproven: a model hypothesis or scanner hit. Default. Not reportable.
	Unproven Confidence = "unproven"
	// Candidate: statically corroborated (e.g. a taint path reaches a sink),
	// but not yet dynamically demonstrated.
	Candidate Confidence = "candidate"
	// Verified: an executed PoC produced the expected deterministic signal and
	// evidence was captured. The ONLY tier that may be reported.
	Verified Confidence = "verified"
	// Refuted: the proof was attempted and the expected signal did not occur.
	Refuted Confidence = "refuted"
)

// Reportable is the single source of truth for "may this leave the console".
func (c Confidence) Reportable() bool { return c == Verified }

// Source is where a lead originated.
type Source string

const (
	SourceAudit   Source = "audit"   // brain code review
	SourceVariant Source = "variant" // variant analysis of a known pattern
	SourceDiff    Source = "diff"    // patch/version diffing
	SourceFuzz    Source = "fuzz"    // fuzzing crash
	SourceIntel   Source = "intel"   // OSINT discovery (GitHub search, advisory feeds, writeups)
	SourceManual  Source = "manual"  // operator-entered
)

// EvidenceKind describes the deterministic signal that proves a bug.
type EvidenceKind string

const (
	EvHTTP  EvidenceKind = "http"  // request/response pair with a reflected/forced marker
	EvState EvidenceKind = "state" // observable state change (auth bypass, record access)
	EvOOB   EvidenceKind = "oob"   // out-of-band callback (blind SSRF/RCE/XXE)
	EvCrash EvidenceKind = "crash" // sanitizer/segfault crash from a fuzz input
	EvDiff  EvidenceKind = "diff"  // before/after differential
)

// Evidence is the captured ground truth that promoted a lead to Verified.
// It must be reproducible: the PoC + the exact signal observed.
type Evidence struct {
	Kind       EvidenceKind `json:"kind"`
	PoC        string       `json:"poc"`                  // the exact request/input/command used
	Observed   string       `json:"observed"`             // what actually came back (trimmed)
	Signal     string       `json:"signal"`               // the deterministic marker that confirms it
	Request    string       `json:"request,omitempty"`    // full request, if HTTP (redact before export)
	Response   string       `json:"response,omitempty"`   // full response, if HTTP (redact before export)
	CapturedAt time.Time    `json:"captured_at"`
}

// ProofObligation states, up front, exactly what would prove the lead. The
// verifier checks the executed PoC's result against ExpectSignal; a match (and
// only a match) promotes to Verified. This is the exploit-completion discipline
// encoded in a type: name the expected outcome, then diff reality against it.
type ProofObligation struct {
	Kind         EvidenceKind `json:"kind"`
	ExpectSignal string       `json:"expect_signal"` // e.g. a unique marker, "HTTP 200 + <token>", "sanitizer: heap-buffer-overflow"
	Describe     string       `json:"describe"`      // human: how proof will be attempted
}

// Lead is a candidate bug flowing through the pipeline.
type Lead struct {
	ID         string          `json:"id"`
	Class      string          `json:"class"`      // vuln class: idor, ssrf, sqli, deserialization, memory, logic, ...
	Target     string          `json:"target"`     // host/URL/file under test (scope-checked before any active proof)
	Location   string          `json:"location"`   // endpoint, file:line, function, param
	Hypothesis string          `json:"hypothesis"` // the model's reasoning (explicitly unverified)
	Source     Source          `json:"source"`
	Proof      ProofObligation `json:"proof"`
	Confidence Confidence      `json:"confidence"`
	CreatedAt  time.Time       `json:"created_at"`
}

// NewLead creates an unproven lead (always starts at Lead confidence).
func NewLead(id, class, target, location, hypothesis string, src Source, proof ProofObligation) *Lead {
	return &Lead{
		ID: id, Class: class, Target: target, Location: location,
		Hypothesis: hypothesis, Source: src, Proof: proof,
		Confidence: Unproven, CreatedAt: time.Now(),
	}
}

// Finding is a Lead that cleared verification. It is the only thing the REPORT
// module is allowed to emit.
type Finding struct {
	Lead
	Evidence   Evidence `json:"evidence"`
	Severity   string   `json:"severity"`   // CVSS vector or qualitative, set at triage
	VerifiedAt time.Time `json:"verified_at"`
}
