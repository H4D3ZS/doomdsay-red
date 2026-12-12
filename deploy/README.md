# Single-host deploy — Mythologia + Offensive Console

One Ubuntu Server box runs **both** the AI (Mythologia) and the console, co-located:

```
┌─ Ubuntu Server (AMD RX 9060XT, RDNA4) ──────────────────────┐
│  mythologia.service  llama.cpp Vulkan → OpenAI /v1 :8080     │
│          ▲ brain                                             │
│  console.service     multi-tenant VR API            :8088    │
│   INTEL → AUDIT(brain) → VERIFY · scope · ownership          │
└──────────────────────────────────────────────────────────────┘
      expose ONLY over Tailscale — never bind 0.0.0.0
```

Mythologia = LoRA `Lord-H4D3ZS/qwen4-neon-mythologia5.2-lora` (CTF/offsec SFT)
on `OBLITERATUS/Qwen4-35B-A3B-OBLITERATED` (56B MoE, ~3B active → fast; ~200 tok/s).

## Install
```bash
git clone https://github.com/H4D3ZS/doomdsay-red.git
cd doomdsay-red
sudo bash deploy/install.sh          # deps, Vulkan, build llama.cpp + console, systemd
sudoedit /etc/aegis/aegis.env        # HF_TOKEN, GITHUB_TOKEN, ADMIN_KEY, GGUF paths, LLAMA_NCPUMOE
sudo -u aegis bash /opt/aegis/deploy/fetch-model.sh
sudo systemctl enable --now mythologia.service console.service
curl -s localhost:8088/v1/healthz    # {"brain":{"up":true,...}}
```

## Model serving notes (16GB VRAM, A3B MoE)
- `llama-server` Vulkan backend (no ROCm needed). RDNA4 needs recent Mesa/kernel.
- If VRAM-OOM: raise `LLAMA_NCPUMOE` (keeps expert tensors in CPU RAM; only the
  ~3B active experts stream to GPU), and/or use a smaller base quant (IQ4_XS→Q3_K_M).
- `LLAMA_KV_QUANT=q8_0` + `-fa` stretch context on 16GB.
- Serve a **merged** quant GGUF (set `MYTHOLOGIA_GGUF`, clear `MYTHOLOGIA_LORA`), or a
  **base GGUF + LoRA** (`MYTHOLOGIA_LORA` = the published adapter GGUF).

## Using the console
```bash
# admin provisions a tenant
curl -sX POST localhost:8088/v1/tenants -H "Authorization: Bearer $ADMIN_KEY" \
  -d '{"name":"me","plan":"pro"}'                       # -> api_key
# tenant: prove ownership, then research
curl -sX POST localhost:8088/v1/ownership/challenge -H "Authorization: Bearer $KEY" -d '{"asset":"mydomain.com"}'
curl -s  "localhost:8088/v1/intel/hunt?class=reflective-rce" -H "Authorization: Bearer $KEY"
```
Active proofs only run against ownership-verified assets. Only verified findings are reported.
