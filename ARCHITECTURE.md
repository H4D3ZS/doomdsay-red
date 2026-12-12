# Aegis → Offensive Console (repurpose-in-place)

Converting the Aegis homelab server (defensive: Pi-hole/CrowdSec/ISP-watchdog/Minecraft)
into an **operator red-team console** on the same Go + embedded-Next.js + systemd chassis,
co-located on the Ubuntu host with **Mythologia** (local Qwen4-35B-A3B, abliterated+finetuned,
~200 tok/s) as the AI brain.

## Core identity: VERIFIED, not slop
The wild is full of AI-hallucinated bug reports and dumb-scanner false positives. This console's
whole value is that **nothing is a finding until it is proven with reproducible evidence**:
- The brain (Mythologia) only ever produces a **LEAD** (hypothesis + a pre-declared proof obligation).
- `internal/verify` is the gate: it executes a **Prover** (HTTP replay, fuzz runner, OOB collector —
  never the model) and promotes a lead to **VERIFIED** only when the expected deterministic signal
  literally appears in the observed bytes. No signal → `refuted`. No obligation → stays a lead.
- Only `Confidence == Verified` is reportable. The model can never certify its own claim.
This is the exploit-completion / triage-validation discipline encoded in types.

## Operating boundary (non-negotiable)
Authorized, **scope-gated** work only — the operator's own bug-bounty targets (within program
scope), CTF/lab targets, and their own infrastructure. Every *active* module (anything that
touches a target) routes through `internal/scope.Guard` and is refused + audited if out of scope.
Nothing is in scope by default. No mass-targeting, no DoS, no auto-exploitation outside scope.

## Chassis reuse (keep)
| Aegis piece | Offensive role |
|---|---|
| Go single binary + embedded Next.js UI | Console shell |
| `handler/sse` (SSEHub) | Live op feed |
| `collector/tailer` | Tool-output streamer (recon/hunt stdout) |
| `db/store` (sqlite) | Engagement + loot/findings store |
| `isp/pinger`,`speedtest` | Recon prober core (host-up, latency, probe) |
| `analyzer/entropy` | Token/secret entropy, JWT/DGA-ish subdomain analysis |
| `handler/api` + `os/exec` | Module runner (scoped) |

## Drop (defensive / out of scope)
`internal/pihole/*`, `internal/router/*` (Huawei ONT), ISP-SLA watchdog + Minecraft/Crafty wiring,
battery/lid/GRUB laptop hardening in `install.sh`.

## New packages
- `internal/brain` — Mythologia client (OpenAI `/v1` compatible, env-configured, chat+stream). **done**
- `internal/scope` — authorization guard (allow/deny rules, audit). **done + tested**
- `internal/finding` — lead/evidence/confidence model (Unproven→Candidate→Verified→Refuted). **done**
- `internal/verify` — the anti-slop gate: scope-guarded, prover-executed, signal-matched promotion. **done + tested**
- `internal/intel` — OSINT discovery: GitHub code search + OSV/GHSA feeds + AI-sink pattern catalog → leads. **done (live-validated)**
- `internal/recon` — scoped recon (resolve, host-up, port/banner, passive subdomain). *next*
- `internal/hunt` — `hunt-*` skill workflows, brain-assisted (next-test suggestions). *later*
- `internal/redteam` — port of `harness/redteam/cell.mjs` + `payloads.json` (AI-redteam / CTF). *later*
- `internal/report` — brain-written findings (CVSS, reproducible). *later*

## Console modules (UI)
RECON · HUNT · AI-REDTEAM · VALIDATE/TRIAGE · REPORT · OPS (feed · engagements · loot · brain health · scope audit).

## Config
- Brain: `BRAIN_BASE_URL` (e.g. `http://127.0.0.1:8080/v1`), `BRAIN_MODEL` (`mythologia`), `BRAIN_API_KEY` (optional).
- Scope: `configs/scope.json` — an `Engagement{name, authorized:true, allow[], deny[]}` loaded at start; refuses all until loaded.

## Build / deploy
Develop on Mac → push to `github.com/H4D3ZS/aegis-homelabserver` (branch `feat/offensive-console`)
→ on Ubuntu `git pull && make build` (single binary `bin/pi-sentinel`, Next.js embedded) → systemd.

## Engine status (post-provers)
- INTEL → brain → VERIFY loop is CLOSED: provers execute, verify promotes only on real signal.
- `internal/prove`: HTTP marker prover + OOB collector/prover (blind bugs). Full-loop tested.
- `internal/verify`: single-operator + SaaS tenant mode (scope AND proven ownership). Tested.
- `internal/intel`: catalog expanded from live OSV data (broken-authz, gradio file-dl, LLM prompt-injection→tool).

## Status
- [x] `internal/brain` (chat/stream/health, operator persona)
- [x] `internal/scope` (guard + audit + tests)
- [ ] wire brain+scope into `main.go`/`handler`, strip defensive subsystems
- [ ] `internal/recon` module + OPS feed
- [ ] frontend: repurpose panels (RECON/OPS first)
- [ ] HUNT / AI-REDTEAM / REPORT

## SaaS layer (sellable + responsible)
Selling an offensive tool means authorization moves from personal discipline to a
platform-enforced control. **Two-tier authorization:**
- **Read-only** (INTEL/AUDIT on public code/advisories): any authenticated tenant.
- **Active** (verify/prove against a live target): the target MUST be an
  ownership-verified asset of that tenant.

New platform packages:
- `internal/tenant` — multi-tenancy + API-key auth (keys stored hashed). **done + tested**
- `internal/ownership` — asset-ownership proof via DNS-TXT / HTTP-file challenge;
  `IsVerified` gates all active testing (subdomain-walk, suffix-trick-safe). **done + tested**

Platform roadmap: per-tenant ownership-gated scope · quotas per Plan · audit/abuse
log · rate limiting · billing (Stripe) · REST API + tenant console · per-tenant data
isolation (sqlite). Operator/legal items (ToS attestation, entity, disclosure policy)
are the business owner's to set — the platform enforces them.

## Deploy (single Ubuntu host: AI + console)
`deploy/` — fresh-Ubuntu installer (Vulkan + llama.cpp + console + systemd), `serve-mythologia.sh`
(llama.cpp Vulkan, merged-GGUF or base+LoRA, MoE `--n-cpu-moe` offload), `mythologia.service` +
`console.service` (brain auto-points at localhost:8080/v1), `fetch-model.sh`, `aegis.env`. **done**
