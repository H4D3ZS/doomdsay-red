#!/usr/bin/env bash
# fetch-model.sh — download Mythologia GGUF assets from Hugging Face (gated).
# Needs HF_TOKEN. Pulls the LoRA adapter GGUF + chat template from the model repo.
# The BASE quantized GGUF (OBLITERATED IQ4_XS/Q3_K_M for 16GB) is large — set its
# repo/path in aegis.env; drop a merged GGUF here instead if you merged offline.
set -euo pipefail
[ -f /etc/aegis/aegis.env ] && set -a && . /etc/aegis/aegis.env && set +a
: "${HF_TOKEN:?set HF_TOKEN}"
DEST="${1:-/opt/aegis/models}"
MODEL_REPO="Lord-H4D3ZS/qwen4-neon-mythologia5.2-lora"
mkdir -p "$DEST"

export HF_TOKEN
dl() { python3 -c "
from huggingface_hub import hf_hub_download
import os
p=hf_hub_download(repo_id='$MODEL_REPO', filename='$1', local_dir='$DEST', token=os.environ['HF_TOKEN'])
print('  got', p)
"; }

echo "==> LoRA adapter GGUF + chat template"
dl "qwen4-neon-mythologia5.2-lora-q8_0.gguf"
dl "adapter/chat_template.jinja" || true

echo
echo "BASE model GGUF: provide a 16GB-fitting quant of OBLITERATUS/Qwen4-35B-A3B-OBLITERATED"
echo "  - if you published one, add it to this script, or"
echo "  - merge+quantize via the qwen4-neon repo (merge_qwen4_neon.py + quantize), then"
echo "    set MYTHOLOGIA_GGUF to the merged file and clear MYTHOLOGIA_LORA."
