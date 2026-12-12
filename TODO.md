# doomdsay-red — status & TODO

Verified-finding vulnerability-research console. Repo: github.com/H4D3ZS/doomdsay-red (public, `main`).
Local dev: `~/Desktop/doomdsay-red`. Go, stdlib-only, all packages tested.

## Run it
```bash
ADMIN_KEY=$(openssl rand -hex 12) GITHUB_TOKEN=$(gh auth token) make console   # :8088
# open http://127.0.0.1:8088/ → create tenant key (POST /v1/tenants w/ admin key) → Connect
```

## Built ✅
- **Engine**: `intel` (GitHub+OSV discovery, 12 patterns incl. reflective-RCE) → `audit`
  (Mythologia triages to *candidate*, never certifies) → `verify`+`prove` (HTTP marker + OOB
  callback; only PROVEN → finding). `finding` = unproven→candidate→verified→refuted.
- **Authorization**: `scope` (refuse-by-default) + `tenant` (hashed API keys) + `ownership`
  (DNS/HTTP challenge). Active proofs require in-scope AND proven-owned.
- **Artifact analysis** (`artifact`): upload APK/IPA/ZIP → **unpacked (archive/zip), per-file**
  secret/key/token/endpoint attribution + notable-file flags. `POST /v1/artifacts`.
- **Chat**: `POST /v1/chat` → Mythologia brain, target-type-aware (web/mobile/iot/hardware).
- **API** (`api`, :8088) + **UI** (`internal/api/web/index.html`): glassmorphism mission-control,
  beginner-friendly copy, target-type switcher reconfigures UI, dropzone, analyst chat.
- **Deploy** (`deploy/`): single Ubuntu host — llama.cpp Vulkan Mythologia + console, systemd.

## Pending / next (priority)
1. **Wire the "Prove it" button** → run a real PoC via `verify`+`prove` against an owned target
   (closes find→verified in the UI). Highest value.
2. **Deep mobile/firmware**: APK decompile (jadx → exported components/intents), firmware
   unpack (binwalk-style). Plug behind the existing `/v1/artifacts` upload.
3. **SSE live feed** (`/v1/events`) — push leads/verdicts in real time.
4. **Stand up Mythologia** on the Ubuntu box → brain goes online (chat/audit live). Until then
   brain shows "offline"; everything else works.
5. REPORT module (brain-written, evidence-attached, CVSS) + per-tenant persistence (sqlite).

## Boundary (non-negotiable)
Authorized, scope-gated, ownership-verified only → coordinated disclosure. Nothing is reported
unless PROVEN. The model proposes; it never certifies.
