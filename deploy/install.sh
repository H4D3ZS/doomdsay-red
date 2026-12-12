#!/usr/bin/env bash
# install.sh — bring up the whole stack on a fresh Ubuntu Server (24.04+):
# the Mythologia model server (llama.cpp Vulkan, AMD) + the offensive console,
# as co-located systemd services. Run as root on the target box.
#
#   sudo bash deploy/install.sh
#
# RX 9060XT is RDNA4 — needs a recent Mesa (24.x+) / kernel (6.11+) for RADV
# Vulkan. llama.cpp uses the Vulkan backend (no ROCm required).
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX=/opt/aegis

echo "==> [1/7] apt dependencies"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y build-essential cmake git curl ca-certificates pkg-config \
  libcurl4-openssl-dev \
  mesa-vulkan-drivers vulkan-tools libvulkan-dev glslc \
  python3 python3-pip

echo "==> [2/7] aegis user + dirs"
id aegis >/dev/null 2>&1 || useradd --system --create-home --home-dir "$PREFIX" --shell /usr/sbin/nologin aegis
usermod -aG render,video aegis || true
mkdir -p "$PREFIX"/{bin,models,state,deploy}
cp -r "$REPO_DIR/deploy/." "$PREFIX/deploy/"
chmod +x "$PREFIX/deploy/"*.sh

echo "==> [3/7] build llama.cpp (Vulkan)"
if [ ! -x "$PREFIX/llama.cpp/build/bin/llama-server" ]; then
  rm -rf "$PREFIX/llama.cpp"
  git clone --depth 1 https://github.com/ggml-org/llama.cpp "$PREFIX/llama.cpp"
  cmake -S "$PREFIX/llama.cpp" -B "$PREFIX/llama.cpp/build" -DGGML_VULKAN=ON -DLLAMA_CURL=ON
  cmake --build "$PREFIX/llama.cpp/build" --config Release -j"$(nproc)" --target llama-server llama-cli
fi

echo "==> [4/7] Go toolchain + build console"
if ! command -v go >/dev/null 2>&1; then
  GO_VER=1.23.4
  curl -sL "https://go.dev/dl/go${GO_VER}.linux-amd64.tar.gz" | tar -C /usr/local -xz
  export PATH=$PATH:/usr/local/go/bin
  echo 'export PATH=$PATH:/usr/local/go/bin' >/etc/profile.d/go.sh
fi
( cd "$REPO_DIR" && /usr/local/go/bin/go build -ldflags="-s -w" -o "$PREFIX/bin/console" ./cmd/console )

echo "==> [5/7] python: huggingface_hub (model fetch)"
pip3 install --break-system-packages -q huggingface_hub || pip3 install -q huggingface_hub

echo "==> [6/7] config + systemd"
mkdir -p /etc/aegis
[ -f /etc/aegis/aegis.env ] || { cp "$PREFIX/deploy/aegis.env.example" /etc/aegis/aegis.env; chmod 600 /etc/aegis/aegis.env; echo "   wrote /etc/aegis/aegis.env (EDIT IT: tokens, ADMIN_KEY, GGUF paths)"; }
install -m644 "$PREFIX/deploy/mythologia.service" /etc/systemd/system/mythologia.service
install -m644 "$PREFIX/deploy/console.service"    /etc/systemd/system/console.service
chown -R aegis:aegis "$PREFIX"
systemctl daemon-reload

echo "==> [7/7] done"
cat <<NEXT

Next:
  1) EDIT  /etc/aegis/aegis.env   (HF_TOKEN, GITHUB_TOKEN, ADMIN_KEY, MYTHOLOGIA_GGUF, LLAMA_NCPUMOE)
  2) FETCH model:   sudo -u aegis HF_TOKEN=... bash $PREFIX/deploy/fetch-model.sh
  3) ENABLE:        systemctl enable --now mythologia.service console.service
  4) CHECK:         curl -s localhost:\${CONSOLE_PORT:-8088}/v1/healthz
  Expose only over Tailscale; never bind 0.0.0.0.
NEXT
