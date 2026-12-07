#!/usr/bin/env bash
# =============================================================================
# IoT Honeypot - local LLM (Ollama) on the host, CPU only
#
# Ollama is bound to 0.0.0.0 so backend containers can reach it through the
# bridge gateway (127.0.0.1 is not reachable from a container namespace).
# infra/firewall/honeypot-fw.sh restricts 11434 to BACKEND_NET_SUBNET, and the
# decoy network is dropped wholesale - apply the firewall before enabling this.
#
#   sudo ./infra/setup_ollama.sh
#   sudo ./infra/setup_ollama.sh --model qwen2.5:3b
#   sudo ./infra/setup_ollama.sh --bind 127.0.0.1:11434   # backend on host only
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$REPO_ROOT/.env"
MODEL="qwen2.5:1.5b"
BIND="0.0.0.0:11434"

log()  { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf '\033[1;33m    WARN: %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --model) MODEL="${2:?--model needs a value}"; shift ;;
    --bind)  BIND="${2:?--bind needs a value}"; shift ;;
    -h|--help) sed -n '2,16p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done

[[ "$(id -u)" -eq 0 ]] || die "run as root: sudo $0"

log "1/4 Ollama binary"
if command -v ollama >/dev/null 2>&1; then
  info "already installed: $(ollama --version 2>/dev/null | head -1)"
else
  # Upstream install script; it also creates the ollama system user + unit.
  curl -fsSL https://ollama.com/install.sh | sh
fi

log "2/4 service tuning for a CPU-only, shared host"
install -d -m 0755 /etc/systemd/system/ollama.service.d
cat > /etc/systemd/system/ollama.service.d/honeypot.conf <<EOF
[Service]
# Backend containers reach the model through the backend bridge gateway.
Environment="OLLAMA_HOST=${BIND}"
# Keep the model resident between attacker commands (5s request timeout).
Environment="OLLAMA_KEEP_ALIVE=30m"
# 1.5b on CPU: one request at a time keeps latency predictable.
Environment="OLLAMA_NUM_PARALLEL=1"
Environment="OLLAMA_MAX_LOADED_MODELS=1"
EOF
systemctl daemon-reload
systemctl enable ollama >/dev/null
systemctl restart ollama

log "3/4 waiting for the API on 127.0.0.1:11434"
ready=0
for _ in $(seq 1 45); do
  if curl -fsS http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
    ready=1; break
  fi
  sleep 1
done
[[ "$ready" -eq 1 ]] || die "ollama API did not come up: journalctl -u ollama -n 50"
info "API is up (listening on ${BIND})"

log "4/4 pulling $MODEL"
ollama pull "$MODEL"

log "smoke test (OpenAI-compatible endpoint used by the shell backend)"
response="$(curl -sS -m 60 http://127.0.0.1:11434/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer ollama' \
  -d "$(cat <<JSON
{"model":"$MODEL","max_tokens":48,"temperature":0.2,
 "messages":[{"role":"system","content":"You are a BusyBox shell on an ARM IP camera. Reply with shell output only."},
             {"role":"user","content":"uname -a"}]}
JSON
)")" || die "smoke test request failed"

if echo "$response" | jq -e '.choices[0].message.content' >/dev/null 2>&1; then
  info "model replied: $(echo "$response" | jq -r '.choices[0].message.content' | head -1)"
else
  warn "unexpected response shape: $(echo "$response" | head -c 300)"
fi

# Keep .env aligned with what was installed.
if [[ -f "$ENV_FILE" ]]; then
  sed -i "s|^OLLAMA_MODEL=.*|OLLAMA_MODEL=${MODEL}|" "$ENV_FILE"
  info "updated OLLAMA_MODEL in .env"
fi

cat <<EOF

Ollama is ready.
  model     : $MODEL
  bind      : $BIND
  endpoint  : http://host.docker.internal:11434/v1/chat/completions
  keep alive: 30m

Reminder: 11434 must stay firewalled to the backend network:
  sudo infra/firewall/honeypot-fw.sh
EOF
