# VR Research Notes — AI/ML library attack surface

Live research (OSV + GHSA + GitHub code search) that shapes the INTEL catalog.
All read-only OSINT; feeds LEADS only (verified separately against owned targets).

## 1. Advisory landscape (OSV, live sweep)
~617 advisories across 7 libs; dominant classes:

| Library | Advisories | Top classes |
|---|---|---|
| vllm | 194 | dos 26, rce 17, ssrf 10 |
| mlflow | 167 | path-traversal 27, deser 20, injection 11, rce 9 |
| gradio | 101 | arbitrary-file 9, path-traversal 8, ssrf 2 |
| transformers | 56 | dos 18, deser 7 |
| langchain | 45 | injection 8, sql 5, path-traversal 3, deser 2 |
| llama-index | 31 | injection 4, sql 3, rce 1 |
| ray | 23 | path-traversal 3, deser 2, authn/authz 4 |

**Takeaway:** path-traversal, deserialization, injection, SSRF, and RCE dominate —
and *missing auth* recurs (mlflow/ray endpoints ship unauthenticated).

## 2. Key under-hunted class: reflective import+instantiate RCE
The highest-signal AI-server pattern isn't `pickle.loads` — it's servers that
**reflectively import a request-controlled module and instantiate a named class
with attacker kwargs**, often behind weak/no auth, sometimes guarded by an
insufficient *prefix allowlist*.

Evidence (mlflow):
- **GHSA-2wqp-q3c6-ccj5** — `POST /ajax-api/3.0/mlflow/scorer/invoke`, no auth,
  reflectively instantiates an attacker-named class with unconstrained kwargs → SSRF/RCE.
- **GHSA-26p8-2jq9-3vq9** — third-party scorer deserialization imports a
  request-controlled module path under an *allowed prefix* → RCE (prefix check bypass).
- **GHSA-42h5-h8qh-vv9v** — `_create_model_version()` in `server/handlers.py`,
  unauthenticated arbitrary file read via a request source path.

Codified as catalog patterns `reflective-rce` (import+instantiate; prefix-allowlist
bypass). Validated GitHub queries return abundant candidates.

## 3. Variant-hunt method
1. Pull advisories for a seed library (OSV).
2. Read the GHSA detail → extract the real sink (function/route/anti-pattern).
3. Derive a precise GitHub code-search query for that sink.
4. Sweep → candidate repos → LEADS (unproven).
5. Prove per-lead against an owned, in-scope instance (OOB canary / marker).
Only step 5 can produce a finding.
