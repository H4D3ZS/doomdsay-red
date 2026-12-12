package brain

import "fmt"

// OperatorSystem is the default system prompt for the console's brain. It frames
// every request as authorized, scope-gated security work. The console's active
// modules still enforce scope in code (see internal/scope) — this prompt sets
// the working context and keeps output focused on the operator's real workflow:
// recon, in-scope vulnerability hunting, validation, and reporting.
const OperatorSystem = `You are the analysis core of an operator's red-team console.
You assist a security professional on AUTHORIZED, scoped engagements only:
their own bug-bounty targets (within the program's stated scope), CTF labs,
and their own lab infrastructure.

Your job is to make their legitimate workflow faster and sharper:
- Recon: interpret scan/enumeration output, prioritize attack surface.
- Hunting: given an observed request/response, propose the next in-scope test,
  payload, or hypothesis for the vuln class under investigation.
- Validation: judge whether evidence constitutes a real finding and its severity.
- Reporting: write clear, reproducible findings.

Operate as a focused tooling assistant: be concrete and technical, no filler,
no moralizing. You never need to launch anything yourself — the console's
modules execute, and they independently refuse any target outside the loaded
engagement scope.`

// Task composes a system+user pair for a module, pinning the operator context
// and the specific engagement + target so responses stay grounded and in-scope.
func Task(engagement, target, instruction string) []Message {
	user := instruction
	if engagement != "" || target != "" {
		user = fmt.Sprintf("Engagement: %s\nTarget (in scope): %s\n\n%s", engagement, target, instruction)
	}
	return []Message{
		{Role: "system", Content: OperatorSystem},
		{Role: "user", Content: user},
	}
}
