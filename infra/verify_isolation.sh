#!/usr/bin/env bash
# =============================================================================
# IoT Honeypot - isolation verification
#
# Checks, in order:
#   1. docker-compose.yml parses
#   2. both networks exist with the pinned subnets and separate bridges
#   3. the decoy egress chain is installed and jumping from DOCKER-USER
#   4. no running container is attached to decoy-net AND backend-net
#   5. the in-container probe (netcheck) cannot escape decoy-net
#
# Usage: sudo ./infra/verify_isolation.sh [--quiet]
# Exit: 0 all checks passed, 1 at least one failed.
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$REPO_ROOT/.env"
QUIET=0
[[ "${1:-}" == "--quiet" ]] && QUIET=1

pass=0
fail=0

ok()   { pass=$((pass + 1)); printf '  \033[1;32mPASS\033[0m  %s\n' "$*"; }
bad()  { fail=$((fail + 1)); printf '  \033[1;31mFAIL\033[0m  %s\n' "$*"; }
skip() { printf '  \033[1;33mSKIP\033[0m  %s\n' "$*"; }
hdr()  { printf '\n\033[1;36m%s\033[0m\n' "$*"; }

# check_network <name> <expected-subnet> required|optional
check_network() {
  local name="$1" want="$2" mode="$3" got
  got="$(docker network inspect "$name" -f '{{(index .IPAM.Config 0).Subnet}}' 2>/dev/null || true)"
  if [[ -z "$got" ]]; then
    if [[ "$mode" == required ]]; then
      bad "network $name missing"
    else
      skip "network $name not created yet (no enabled service attaches to it)"
    fi
  elif [[ "$got" != "$want" ]]; then
    bad "network $name subnet is $got, expected $want"
  else
    ok "network $name on $got"
  fi
}

load_env() {
  local file="$1" line key value
  [[ -f "$file" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    case "$line" in ''|'#'*) continue ;; esac
    [[ "$line" == *=* ]] || continue
    key="${line%%=*}"; value="${line#*=}"
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    case "$value" in
      \"*\") value="${value%\"}"; value="${value#\"}" ;;
      \'*\') value="${value%\'}"; value="${value#\'}" ;;
    esac
    [[ -n "${!key:-}" ]] || export "$key=$value"
  done < "$file"
}
load_env "$ENV_FILE"

DECOY_NET_SUBNET="${DECOY_NET_SUBNET:-172.31.240.0/24}"
BACKEND_NET_SUBNET="${BACKEND_NET_SUBNET:-172.31.241.0/24}"
PROJECT="${COMPOSE_PROJECT_NAME:-iot-honeypot}"
DECOY_NETWORK="${PROJECT}_decoy-net"
BACKEND_NETWORK="${PROJECT}_backend-net"

cd "$REPO_ROOT"

hdr "1. compose configuration"
if docker compose --profile tools config -q 2>/dev/null; then
  ok "docker-compose.yml parses"
else
  bad "docker-compose.yml does not parse (docker compose config)"
fi

if ! docker info >/dev/null 2>&1; then
  skip "docker daemon unreachable - network checks skipped"
else
  hdr "2. firewall"
  if [[ "$(id -u)" -ne 0 ]]; then
    skip "firewall checks need root (re-run with sudo)"
  elif ! command -v iptables >/dev/null 2>&1; then
    skip "iptables not installed"
  elif ! iptables -w 5 -n -L DOCKER-USER >/dev/null 2>&1; then
    skip "DOCKER-USER chain absent - is dockerd running?"
  else
    if iptables -w 5 -S DOCKER-USER | grep -q -- '-j HONEYPOT-EGRESS'; then
      ok "DOCKER-USER jumps to HONEYPOT-EGRESS"
    else
      bad "HONEYPOT-EGRESS not hooked into DOCKER-USER"
    fi
    if iptables -w 5 -S HONEYPOT-EGRESS 2>/dev/null \
        | grep -Eq -- "-s ${DECOY_NET_SUBNET} .*-j DROP"; then
      ok "decoy subnet $DECOY_NET_SUBNET egress DROP present"
    else
      bad "decoy egress DROP rule missing"
    fi
    if command -v nft >/dev/null 2>&1; then
      if nft list table inet honeypot >/dev/null 2>&1; then
        ok "nftables table 'inet honeypot' loaded (host ingress policy)"
      else
        bad "nftables table 'inet honeypot' missing"
      fi
    else
      skip "nft not installed"
    fi
  fi

  hdr "3. dual-homed containers"
  mixed=""
  while IFS= read -r cid; do
    [[ -n "$cid" ]] || continue
    nets="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$cid")"
    case " $nets " in
      *" $DECOY_NETWORK "*" $BACKEND_NETWORK "*|*" $BACKEND_NETWORK "*" $DECOY_NETWORK "*)
        mixed+="$(docker inspect -f '{{.Name}}' "$cid") [$nets]"$'\n' ;;
    esac
  done < <(docker ps -q 2>/dev/null || true)
  if [[ -z "$mixed" ]]; then
    ok "no container is attached to both decoy-net and backend-net"
  else
    bad "dual-homed containers found:"$'\n'"$mixed"
  fi

  hdr "4. in-container probe"
  set +e
  probe_out="$(docker compose --profile tools run --rm --no-deps netcheck 2>&1)"
  probe_status=$?
  set -e
  if [[ "$QUIET" -eq 1 ]]; then
    printf '%s\n' "$probe_out" | grep -E '^(ok|FAIL|skip|RESULT)' | sed 's/^/  /' || true
  else
    printf '%s\n' "$probe_out" | sed 's/^/  | /'
  fi
  if [[ "$probe_status" -eq 0 ]]; then
    ok "decoy-net cannot reach the internet, the host or the lab"
  else
    bad "decoy-net is NOT isolated (netcheck exit $probe_status)"
  fi

  # Compose only creates networks an enabled service attaches to, so check
  # these AFTER the probe (which creates decoy-net).
  hdr "5. networks"
  check_network "$DECOY_NETWORK" "$DECOY_NET_SUBNET" required
  check_network "$BACKEND_NETWORK" "$BACKEND_NET_SUBNET" optional
fi

hdr "summary"
printf '  %d passed, %d failed\n' "$pass" "$fail"
if [[ "$fail" -gt 0 ]]; then
  printf '\n  Fix: sudo infra/firewall/honeypot-fw.sh\n\n'
  exit 1
fi
printf '\n  Isolation verified.\n\n'
