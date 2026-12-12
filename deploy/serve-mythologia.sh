#!/usr/bin/env bash
# serve-mythologia.sh — launch the Mythologia model on llama.cpp (Vulkan / AMD)
# as an OpenAI-compatible /v1 server. Reads /etc/aegis/aegis.env. The console's
# brain points at http://LLAMA_HOST:LLAMA_PORT/v1.
set -euo pipefail

[ -f /etc/aegis/aegis.env ] && set -a && . /etc/aegis/aegis.env && set +a

: "${MYTHOLOGIA_GGUF:?set MYTHOLOGIA_GGUF to the base/merged .gguf}"
LLAMA_BIN="${LLAMA_BIN:-/opt/aegis/llama.cpp/build/bin/llama-server}"

args=(
  -m "$MYTHOLOGIA_GGUF"
  --alias "${LLAMA_ALIAS:-mythologia}"
  --host "${LLAMA_HOST:-127.0.0.1}"
  --port "${LLAMA_PORT:-8080}"
  -c "${LLAMA_CTX:-16384}"
  -ngl "${LLAMA_NGL:-99}"
  --no-webui
)

# LoRA adapter (skip if the GGUF is already merged)
[ -n "${MYTHOLOGIA_LORA:-}" ] && args+=(--lora "$MYTHOLOGIA_LORA")
# qwen4 chat template from the HF repo
[ -n "${CHAT_TEMPLATE:-}" ] && [ -f "${CHAT_TEMPLATE}" ] && args+=(--chat-template-file "$CHAT_TEMPLATE")
# MoE expert offload to CPU RAM (A3B: only ~3B active; raise to fit 16GB VRAM)
[ "${LLAMA_NCPUMOE:-0}" -gt 0 ] && args+=(--n-cpu-moe "$LLAMA_NCPUMOE")
# KV-cache quant to stretch context on 16GB
[ -n "${LLAMA_KV_QUANT:-}" ] && args+=(--cache-type-k "$LLAMA_KV_QUANT" --cache-type-v "$LLAMA_KV_QUANT")
[ "${LLAMA_FLASH_ATTN:-1}" = "1" ] && args+=(-fa)
[ -n "${LLAMA_API_KEY:-}" ] && args+=(--api-key "$LLAMA_API_KEY")

echo "[mythologia] $LLAMA_BIN ${args[*]}"
exec "$LLAMA_BIN" "${args[@]}"
