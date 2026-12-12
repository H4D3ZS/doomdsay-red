package intel

import "github.com/H4D3ZS/doomdsay-red/internal/finding"

// Pattern is a fertile sink: a code shape that frequently becomes a real
// vulnerability, paired with a GitHub code-search query to find it and a
// pre-declared proof obligation so any lead it spawns can only become a finding
// by being demonstrated (never by the model's say-so).
type Pattern struct {
	Name        string               // human label
	Class       string               // vuln class
	Query       string               // GitHub code-search expression
	Why         string               // why this is fertile
	ProofKind   finding.EvidenceKind // how it would be proven
	ProofSignal string               // the deterministic signal that confirms it
	ProofHint   string               // how the verifier/operator would attempt proof
}

// AICatalog targets fast-moving AI/ML libraries, where these sinks are common
// and under-reviewed. Queries are starting points — tune per hunt.
var AICatalog = []Pattern{
	{
		Name:        "Unsafe torch.load (pickle RCE)",
		Class:       "deserialization",
		Query:       "torch.load weights_only=False language:python",
		Why:         "torch.load unpickles arbitrary objects; a crafted checkpoint = code execution on load",
		ProofKind:   finding.EvOOB,
		ProofSignal: "AEGIS-OOB-", // unique callback token the malicious pickle must emit
		ProofHint:   "load a benign PoC checkpoint whose reduce() hits an OOB canary; confirm the callback fires (your lab instance only)",
	},
	{
		Name:        "pickle.loads on external data",
		Class:       "deserialization",
		Query:       "pickle.loads request language:python",
		Why:         "deserializing attacker-reachable bytes with pickle is direct RCE",
		ProofKind:   finding.EvOOB,
		ProofSignal: "AEGIS-OOB-",
		ProofHint:   "send a PoC pickle to the reachable endpoint; confirm OOB canary callback",
	},
	{
		Name:        "yaml.load without SafeLoader",
		Class:       "deserialization",
		Query:       "yaml.load( -SafeLoader -Loader=yaml.SafeLoader language:python",
		Why:         "full-loader YAML constructs Python objects → RCE via !!python/object",
		ProofKind:   finding.EvOOB,
		ProofSignal: "AEGIS-OOB-",
		ProofHint:   "feed a YAML payload with a python/object/apply canary to the parser; confirm callback",
	},
	{
		Name:        "SSRF in model/dataset fetcher",
		Class:       "ssrf",
		Query:       "requests.get( request language:python",
		Why:         "model/dataset loaders fetch user-supplied URLs with no allowlist → SSRF to metadata/internal",
		ProofKind:   finding.EvOOB,
		ProofSignal: "AEGIS-OOB-",
		ProofHint:   "point the fetch at your OOB host; confirm the server-side request arrives",
	},
	{
		Name:        "Path traversal in artifact/file handler",
		Class:       "path-traversal",
		Query:       "os.path.join artifact_path language:python",
		Why:         "artifact/download handlers join user path without normalization → arbitrary file read/write",
		ProofKind:   finding.EvHTTP,
		ProofSignal: "root:x:0:0:", // /etc/passwd marker on successful traversal read
		ProofHint:   "request ../../../../etc/passwd via the handler on your lab instance; confirm the marker in the response",
	},
	{
		Name:        "eval/exec on request-derived input",
		Class:       "code-injection",
		Query:       "eval( request language:python",
		Why:         "eval/exec over attacker-influenced strings = direct code execution",
		ProofKind:   finding.EvOOB,
		ProofSignal: "AEGIS-OOB-",
		ProofHint:   "inject an expression that triggers the OOB canary; confirm callback",
	},
	{
		Name:        "subprocess shell=True with user input",
		Class:       "command-injection",
		Query:       "subprocess shell=True request language:python",
		Why:         "shell=True with interpolated user input → command injection",
		ProofKind:   finding.EvOOB,
		ProofSignal: "AEGIS-OOB-",
		ProofHint:   "inject a benign `;curl <oob>` style separator on your lab instance; confirm callback",
	},
	{
		Name:        "Missing authorization on API route",
		Class:       "broken-authz",
		Query:       "@app.post language:python -Depends -current_user",
		Why:         "AI-server endpoints (mlflow trace API, ray) frequently ship with no auth check on privileged routes",
		ProofKind:   finding.EvHTTP,
		ProofSignal: "", // module sets a per-endpoint signal (privileged data/marker) at hunt time
		ProofHint:   "call the route unauthenticated against your lab instance; confirm privileged data/action in the response",
	},
	{
		Name:        "Arbitrary file download handler (gradio-class)",
		Class:       "path-traversal",
		Query:       "send_file filename request language:python",
		Why:         "file-download endpoints join user input into a path without normalization (gradio had 9+)",
		ProofKind:   finding.EvHTTP,
		ProofSignal: "root:x:0:0:",
		ProofHint:   "request a traversal path to /etc/passwd on your lab instance; confirm the marker",
	},
	{
		// Research-derived (GHSA-2wqp-q3c6-ccj5, GHSA-26p8-2jq9-3vq9, mlflow scorer/invoke):
		// AI servers reflectively import+instantiate an attacker-named class from JSON.
		Name:        "Reflective import+instantiate from request (RCE)",
		Class:       "reflective-rce",
		Query:       "getattr(importlib.import_module request language:python",
		Why:         "server imports a request-controlled module and instantiates a named class with user kwargs → RCE (the real mlflow scorer class)",
		ProofKind:   finding.EvOOB,
		ProofSignal: "AEGIS-OOB-",
		ProofHint:   "register a class whose __init__ hits the OOB canary via the reflective path on your lab instance; confirm callback",
	},
	{
		// The allowlist is usually a prefix check — bypassable.
		Name:        "Prefix-allowlist import bypass (RCE)",
		Class:       "reflective-rce",
		Query:       "importlib.import_module startswith language:python",
		Why:         "dynamic import guarded only by module.startswith(prefix) → sibling/shadow module bypass → RCE",
		ProofKind:   finding.EvOOB,
		ProofSignal: "AEGIS-OOB-",
		ProofHint:   "craft a module path that satisfies the prefix check but resolves to attacker code; confirm OOB callback on your lab instance",
	},
	{
		Name:        "LLM prompt-injection to tool/eval",
		Class:       "prompt-injection",
		Query:       "PythonREPLTool OR load_tools agent language:python",
		Why:         "LangChain-style agents expose eval/shell tools; indirect injection reaches the tool (injection was the #1 class)",
		ProofKind:   finding.EvOOB,
		ProofSignal: "AEGIS-OOB-",
		ProofHint:   "seed injected content that steers the agent to hit the OOB canary on your lab instance; confirm callback",
	},
}

// ByClass returns catalog patterns for a vuln class (empty = all).
func ByClass(class string) []Pattern {
	if class == "" {
		return AICatalog
	}
	var out []Pattern
	for _, p := range AICatalog {
		if p.Class == class {
			out = append(out, p)
		}
	}
	return out
}
