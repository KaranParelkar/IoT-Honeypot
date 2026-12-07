#!/usr/bin/env bash
# =============================================================================
# IoT Honeypot - host firewall for decoy isolation (idempotent)
#
#   1. DOCKER-USER -> HONEYPOT-EGRESS chain: drops everything originating from
#      the decoy subnet except traffic to other decoys and conntrack replies.
#   2. nftables `inet honeypot` table: drops decoy-bridge traffic arriving at
#      the host itself, and restricts the honeypot surface to the lab CIDR.
#
# Usage:
#   sudo infra/firewall/honeypot-fw.sh              apply
#   sudo infra/firewall/honeypot-fw.sh --no-input   skip the nftables table
#   sudo infra/firewall/honeypot-fw.sh --force      apply ingress policy even if
#                                                   this SSH session is outside
#                                                   LAB_CIDR (lockout risk)
#   sudo infra/firewall/honeypot-fw.sh --teardown   remove everything it added
#   sudo infra/firewall/honeypot-fw.sh --dry-run    print what would run
#
# Exit codes: 0 ok, 1 configuration/apply error, 2 missing prerequisite.
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
ENV_FILE="${ENV_FILE:-$REPO_ROOT/.env}"
NFT_TEMPLATE="$SCRIPT_DIR/host-input.nft"

DECOY_NET_SUBNET="${DECOY_NET_SUBNET:-172.31.240.0/24}"
BACKEND_NET_SUBNET="${BACKEND_NET_SUBNET:-172.31.241.0/24}"
DECOY_BRIDGE="${DECOY_BRIDGE:-decoy-br0}"
LAB_CIDR="${LAB_CIDR:-192.168.0.0/16}"
DECOY_TCP_PORTS="${DECOY_TCP_PORTS:-21,22,23,80,102,502,554,1883,8080,8001,8002,8003,2223,2224}"
DECOY_UDP_PORTS="${DECOY_UDP_PORTS:-161}"
PORT_API="${PORT_API:-8000}"
PORT_OLLAMA="${PORT_OLLAMA:-11434}"
MGMT_SSH_PORT="${MGMT_SSH_PORT:-22022}"

APPLY_INPUT=1
TEARDOWN=0
DRY_RUN=0
FORCE=0

CHAIN="HONEYPOT-EGRESS"
NFT_TABLE="inet honeypot"

log()  { printf '[honeypot-fw] %s\n' "$*"; }
warn() { printf '[honeypot-fw] WARN: %s\n' "$*" >&2; }
die()  { printf '[honeypot-fw] ERROR: %s\n' "$*" >&2; exit "${2:-1}"; }

# --- minimal, safe .env parser (KEY=VALUE only, no shell evaluation) ---------
load_env() {
  local file="$1" line key value
  [[ -f "$file" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    case "$line" in ''|'#'*) continue ;; esac
    [[ "$line" == *=* ]] || continue
    key="${line%%=*}"
    value="${line#*=}"
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    case "$value" in
      \"*\") value="${value%\"}"; value="${value#\"}" ;;
      \'*\') value="${value%\'}"; value="${value#\'}" ;;
      *) value="${value%% \#*}" ;;
    esac
    # Real environment wins over .env
    [[ -n "${!key:-}" ]] || export "$key=$value"
  done < "$file"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-input) APPLY_INPUT=0 ;;
    --teardown) TEARDOWN=1 ;;
    --dry-run)  DRY_RUN=1 ;;
    --force)    FORCE=1 ;;
    -h|--help)  sed -n '2,20p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done

load_env "$ENV_FILE"

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '  + %s\n' "$*"
  else
    "$@"
  fi
}

require() {
  command -v "$1" >/dev/null 2>&1 || die "missing prerequisite: $1" 2
}

[[ "$(id -u)" -eq 0 || "$DRY_RUN" -eq 1 ]] || die "run as root (sudo)" 2
require iptables

if ! iptables -w 5 -n -L DOCKER-USER >/dev/null 2>&1; then
  die "DOCKER-USER chain not found - is the Docker daemon running?" 2
fi

# ---------------------------------------------------------------------------
# 1. Decoy egress drop (FORWARD path, for traffic leaving the decoy subnet)
# ---------------------------------------------------------------------------
teardown_iptables() {
  log "removing iptables chain $CHAIN"
  while iptables -w 5 -C DOCKER-USER -j "$CHAIN" 2>/dev/null; do
    run iptables -w 5 -D DOCKER-USER -j "$CHAIN"
    # In dry-run the delete is only printed, so the probe would loop forever.
    [[ "$DRY_RUN" -eq 1 ]] && break
  done
  if iptables -w 5 -n -L "$CHAIN" >/dev/null 2>&1; then
    run iptables -w 5 -F "$CHAIN"
    run iptables -w 5 -X "$CHAIN"
  fi
}

apply_iptables() {
  log "decoy subnet $DECOY_NET_SUBNET -> egress DROP (except decoy-to-decoy)"
  if ! iptables -w 5 -n -L "$CHAIN" >/dev/null 2>&1; then
    run iptables -w 5 -N "$CHAIN"
  else
    run iptables -w 5 -F "$CHAIN"
  fi
  run iptables -w 5 -A "$CHAIN" -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
  run iptables -w 5 -A "$CHAIN" -s "$DECOY_NET_SUBNET" -d "$DECOY_NET_SUBNET" -j RETURN
  run iptables -w 5 -A "$CHAIN" -s "$DECOY_NET_SUBNET" \
      -m limit --limit 5/min -j LOG --log-prefix "honeypot-egress: " --log-level 4
  run iptables -w 5 -A "$CHAIN" -s "$DECOY_NET_SUBNET" -j DROP
  run iptables -w 5 -A "$CHAIN" -j RETURN

  while iptables -w 5 -C DOCKER-USER -j "$CHAIN" 2>/dev/null; do
    run iptables -w 5 -D DOCKER-USER -j "$CHAIN"
    [[ "$DRY_RUN" -eq 1 ]] && break
  done
  run iptables -w 5 -I DOCKER-USER 1 -j "$CHAIN"
}

# ---------------------------------------------------------------------------
# 2. Host ingress policy (INPUT path, for decoy -> host-gateway traffic)
# ---------------------------------------------------------------------------
teardown_nft() {
  if command -v nft >/dev/null 2>&1 && nft list table $NFT_TABLE >/dev/null 2>&1; then
    log "removing nftables table $NFT_TABLE"
    run nft delete table $NFT_TABLE
  else
    log "nftables table $NFT_TABLE not present"
  fi
}

admin_session_source() {
  [[ -n "${SSH_CONNECTION:-}" ]] || return 1
  printf '%s\n' "${SSH_CONNECTION%% *}"
}

# True when $1 is inside $LAB_CIDR. Unverifiable input returns true (do not block).
source_in_lab() {
  command -v python3 >/dev/null 2>&1 || return 0
  python3 - "$1" "$LAB_CIDR" <<'PY'
import ipaddress, sys
src, cidr = sys.argv[1], sys.argv[2]
try:
    ok = ipaddress.ip_address(src) in ipaddress.ip_network(cidr, strict=False)
except ValueError:
    ok = True
sys.exit(0 if ok else 1)
PY
}

apply_nft() {
  require nft
  [[ -f "$NFT_TEMPLATE" ]] || die "missing template: $NFT_TEMPLATE"

  # Lockout guard: the table drops admin SSH from outside LAB_CIDR.
  if [[ "$FORCE" -eq 0 ]] && src="$(admin_session_source)"; then
    if ! source_in_lab "$src"; then
      warn "your SSH session comes from $src, which is outside LAB_CIDR=$LAB_CIDR"
      warn "skipping the host ingress policy so it cannot lock you out"
      warn "fix LAB_CIDR (or add your management network), then re-run;"
      warn "use --force only if you have console/out-of-band access"
      return 0
    fi
  fi

  log "host ingress: decoys cannot reach host services; surface is lab-only"
  local rendered
  rendered="$(mktemp)"

  sed \
    -e "s|__LAB_CIDR__|${LAB_CIDR}|g" \
    -e "s|__DECOY_BRIDGE__|${DECOY_BRIDGE}|g" \
    -e "s|__DECOY_TCP_PORTS__|${DECOY_TCP_PORTS}|g" \
    -e "s|__DECOY_UDP_PORTS__|${DECOY_UDP_PORTS}|g" \
    -e "s|__API_PORT__|${PORT_API}|g" \
    -e "s|__OLLAMA_PORT__|${PORT_OLLAMA}|g" \
    -e "s|__MGMT_SSH_PORT__|${MGMT_SSH_PORT}|g" \
    -e "s|__BACKEND_NET_SUBNET__|${BACKEND_NET_SUBNET}|g" \
    "$NFT_TEMPLATE" > "$rendered"

  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '  + nft -f %s\n' "$rendered"
    sed 's/^/    /' "$rendered"
    rm -f "$rendered"
    return 0
  fi

  # Single table, so delete-then-add. Established flows are unaffected and the
  # table is rebuilt in one nft transaction.
  nft delete table $NFT_TABLE 2>/dev/null || true
  nft -f "$rendered"
  rm -f "$rendered"
}

if [[ "$TEARDOWN" -eq 1 ]]; then
  teardown_iptables
  [[ "$APPLY_INPUT" -eq 1 ]] && teardown_nft
  log "done"
  exit 0
fi

apply_iptables
[[ "$APPLY_INPUT" -eq 1 ]] && apply_nft

if [[ "$DRY_RUN" -eq 0 ]]; then
  log "verifying..."
  if ! iptables -w 5 -S "$CHAIN" | grep -Eq -- "-s ${DECOY_NET_SUBNET} .*-j DROP"; then
    die "egress DROP rule missing after apply"
  fi
  log "egress isolation active; next: sudo infra/verify_isolation.sh"
fi
log "done"
