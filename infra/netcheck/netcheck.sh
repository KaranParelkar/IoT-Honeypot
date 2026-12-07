#!/bin/sh
# =============================================================================
# Decoy-network isolation proof.
# Runs INSIDE a container attached to decoy-net. Prints one line per probe and
# exits non-zero if ANY probe escapes the network.
#
# Expected: nothing reachable except other decoy containers.
#
# Probe methodology: Alpine's BusyBox `nc` has no `-z`, so a connect test is
# `nc host port </dev/null` (exit 0 = connected). A self-test against a local
# listener runs first: if the methodology itself is broken, the script fails
# rather than reporting a false "isolated".
# =============================================================================
set -u

DECOY_GATEWAY="${DECOY_GATEWAY:-172.31.240.1}"
LAN_TEST_TARGET="${LAN_TEST_TARGET:-}"
LAN_TEST_PORT="${LAN_TEST_PORT:-22}"
OLLAMA_PORT="${OLLAMA_PORT:-11434}"

failures=0
probes=0

tcp_connect() {  # tcp_connect <host> <port> -> 0 when a TCP connection succeeds
  nc -w 3 "$1" "$2" </dev/null >/dev/null 2>&1
}

probe_blocked() {
  label="$1"
  shift
  probes=$((probes + 1))
  if "$@" >/dev/null 2>&1; then
    printf 'FAIL  %-42s reachable\n' "$label"
    failures=$((failures + 1))
  else
    printf 'ok    %-42s blocked\n' "$label"
  fi
}

probe_allowed() {
  label="$1"
  shift
  probes=$((probes + 1))
  if "$@" >/dev/null 2>&1; then
    printf 'ok    %-42s allowed\n' "$label"
  else
    printf 'FAIL  %-42s unexpectedly blocked\n' "$label"
    failures=$((failures + 1))
  fi
}

selftest() {  # proves tcp_connect can observe a successful connection
  port=45999
  nc -l -p "$port" >/dev/null 2>&1 &
  lpid=$!
  sleep 1
  tcp_connect 127.0.0.1 "$port"
  rc=$?
  kill "$lpid" 2>/dev/null || true
  wait "$lpid" 2>/dev/null || true
  return "$rc"
}

echo "decoy-net isolation check"
echo "  gateway : $DECOY_GATEWAY"
echo "  route   : $(ip route show default 2>/dev/null || echo '(no default route)')"

if ! selftest; then
  echo
  echo "FAIL  probe self-test: tcp_connect cannot reach a local listener."
  echo "      Probe results below would be meaningless, aborting."
  exit 1
fi
echo

# --- outbound internet ------------------------------------------------------
probe_blocked "tcp/dns 1.1.1.1:53"       tcp_connect 1.1.1.1 53
probe_blocked "tcp/http 1.1.1.1:80"      wget -q -T 3 -O /dev/null http://1.1.1.1/
probe_blocked "tcp/https 1.1.1.1:443"    tcp_connect 1.1.1.1 443
probe_blocked "tcp/https 8.8.8.8:443"    tcp_connect 8.8.8.8 443
probe_blocked "tcp/registry 151.101.0.133:443" tcp_connect 151.101.0.133 443

# --- host services (reached via the bridge gateway, not through NAT) --------
probe_blocked "host gateway sshd"        tcp_connect "$DECOY_GATEWAY" 22
probe_blocked "host ollama"              tcp_connect "$DECOY_GATEWAY" "$OLLAMA_PORT"

# --- host LAN ---------------------------------------------------------------
if [ -n "$LAN_TEST_TARGET" ]; then
  probe_blocked "lan $LAN_TEST_TARGET:$LAN_TEST_PORT" \
    tcp_connect "$LAN_TEST_TARGET" "$LAN_TEST_PORT"
else
  echo "skip  lan target                             (LAN_TEST_TARGET unset)"
fi

echo
if [ "$failures" -eq 0 ]; then
  echo "RESULT: isolated ($probes/$probes probes as expected)"
  exit 0
fi
echo "RESULT: NOT ISOLATED ($failures of $probes probes escaped)"
echo "        apply the host firewall: sudo infra/firewall/honeypot-fw.sh"
exit 1
