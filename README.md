# doomdsay-red

**A verified-finding vulnerability-research console.** Brained by a local, uncensored
CTF/offsec model (Mythologia); built so that **nothing is a finding until it is
proven with reproducible evidence** — the opposite of the AI-slop bug reports and
false-positive scanners flooding the field.

> **Authorized use only.** This is for scoped, authorized security work: your own
> bug-bounty targets (within program scope), CTF/lab targets, and your own
> infrastructure — toward coordinated disclosure. Authorization is enforced in
> code: active testing requires an engagement **scope** *and*, in SaaS mode,
> **proven ownership** of the target. Read-only research touches only public code.

## How it works
```
INTEL ───────► AUDIT ─────────► VERIFY ───────► REPORT
GitHub+OSV     Mythologia       prove (HTTP/OOB)  verified only
(public)       → candidate      → verified        with evidence
   │              (never certifies itself)            ▲
   └──────────── scope · tenant · ownership gate everything active ─┘
```
- **INTEL** — mines GitHub code search + OSV/GHSA for fertile sinks in fast-moving
  AI/ML libraries (unsafe deserialization, SSRF, path-traversal, reflective-import
  RCE, prompt-injection→tool). Emits **unproven leads**.
- **AUDIT** — Mythologia reads the actual code and triages a lead to `candidate`
  (statically corroborated) — it can **never** mark something verified.
- **VERIFY / PROVE** — an executor (HTTP marker replay, out-of-band callback
  collector) runs a real PoC; a lead becomes **`verified`** only when the expected
  deterministic signal appears in the real observed bytes. No proof → no finding.
- **Authorization** — `scope` (refuse-by-default) + `tenant` (hashed API keys) +
  `ownership` (DNS/HTTP challenge). Active proofs require in-scope **and** owned.

## Run
```bash
make test                      # engine tests
BRAIN_BASE_URL=http://127.0.0.1:8080/v1 BRAIN_MODEL=mythologia \
  ADMIN_KEY=$(openssl rand -hex 16) make console     # REST API on :8088
go run ./cmd/intel-demo reflective-rce               # live lead hunt (needs `gh auth`)
```

## Deploy (single Ubuntu host: AI + console)
`deploy/` brings up Mythologia (llama.cpp **Vulkan/AMD**) + the console as co-located
systemd services on a fresh Ubuntu box — see [`deploy/README.md`](deploy/README.md).
The brain is the LoRA `Lord-H4D3ZS/qwen4-neon-mythologia5.2-lora` on
`OBLITERATUS/Qwen4-35B-A3B-OBLITERATED` (MoE, ~3B active → ~200 tok/s).

## Design docs
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — the verified-not-slop principle, module map, SaaS model.
- [`RESEARCH.md`](RESEARCH.md) — the AI-library attack-surface research that shapes the catalog.
