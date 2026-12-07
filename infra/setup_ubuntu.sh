#!/usr/bin/env bash
# =============================================================================
# IoT Honeypot - Phase 0 host setup (Ubuntu Server 22.04 / 24.04)
#
# Idempotent. Installs Docker Engine + Compose plugin, creates the data tree,
# generates .env with an API key, and installs/enables the decoy isolation
# firewall. It never changes your sshd configuration (see the warning at the
# end) and never touches unrelated firewall rules.
#
#   sudo ./infra/setup_ubuntu.sh                 # full setup
#   sudo ./infra/setup_ubuntu.sh --skip-docker   # docker already installed
#   sudo ./infra/setup_ubuntu.sh --no-firewall   # do not install/apply rules
#   sudo ./infra/setup_ubuntu.sh --verify        # run the isolation proof too
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$REPO_ROOT/.env"
INSTALL_PREFIX="/opt/iot-honeypot"

SKIP_DOCKER=0
DO_FIREWALL=1
DO_VERIFY=0

log()  { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf '\033[1;33m    WARN: %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-docker) SKIP_DOCKER=1 ;;
    --no-firewall) DO_FIREWALL=0 ;;
    --verify)      DO_VERIFY=1 ;;
    -h|--help)     sed -n '2,20p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
  shift
done

[[ "$(id -u)" -eq 0 ]] || die "run as root: sudo $0"
[[ -f "$REPO_ROOT/docker-compose.yml" ]] || die "docker-compose.yml not found in $REPO_ROOT"

export DEBIAN_FRONTEND=noninteractive

# ---------------------------------------------------------------------------
log "1/7 base packages"
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg jq nftables iproute2 rsync \
  >/dev/null
info "ok"

# ---------------------------------------------------------------------------
log "2/7 Docker Engine + Compose plugin"
if [[ "$SKIP_DOCKER" -eq 1 ]]; then
  info "skipped (--skip-docker)"
elif command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  info "already installed: $(docker --version)"
else
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
    -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  # shellcheck disable=SC1091
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] \
https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io \
    docker-buildx-plugin docker-compose-plugin >/dev/null
  systemctl enable --now docker
  info "installed: $(docker --version)"
fi

if [[ -n "${SUDO_USER:-}" ]] && ! id -nG "$SUDO_USER" | grep -qw docker; then
  usermod -aG docker "$SUDO_USER"
  info "added $SUDO_USER to the docker group (re-login to use it without sudo)"
fi

# ---------------------------------------------------------------------------
log "3/7 data tree"
if [[ ! -f "$ENV_FILE" ]]; then
  cp "$REPO_ROOT/.env.example" "$ENV_FILE"
  api_key="$(openssl rand -hex 32)"
  sed -i "s|^API_KEY=.*|API_KEY=${api_key}|" "$ENV_FILE"
  chmod 0600 "$ENV_FILE"
  info "generated .env with a random API_KEY - review LAB_CIDR and DECOY_BIND_IP"
else
  info ".env already exists, left untouched"
fi

# shellcheck disable=SC1090
set -a; . "$ENV_FILE"; set +a
DATA_DIR="${DATA_DIR:-./data}"
[[ "$DATA_DIR" = /* ]] || DATA_DIR="$REPO_ROOT/${DATA_DIR#./}"

install -d -m 0750 "$DATA_DIR"
for sub in logs/cowrie logs/conpot logs/mosquitto logs/mqtt logs/opencanary db captures geoip; do
  install -d -m 0770 "$DATA_DIR/$sub"
done
info "data tree: $DATA_DIR"
info "per-decoy ownership is set by the log-init service on every 'compose up'"

# ---------------------------------------------------------------------------
log "4/7 compose validation"
cd "$REPO_ROOT"
# Compose prunes profile-gated services (and then their unused networks), so
# validate with the profiles that own the decoys and the netcheck probe.
docker compose --profile core --profile tools config -q && info "docker-compose.yml is valid"

# ---------------------------------------------------------------------------
log "5/7 firewall + systemd unit"
if [[ "$DO_FIREWALL" -eq 1 ]]; then
  install -d -m 0755 "$INSTALL_PREFIX/infra/firewall"
  install -m 0755 "$REPO_ROOT/infra/firewall/honeypot-fw.sh" \
    /usr/local/sbin/honeypot-fw.sh
  install -m 0644 "$REPO_ROOT/infra/firewall/host-input.nft" \
    "$INSTALL_PREFIX/infra/firewall/host-input.nft"
  # The installed copy needs the template next to it.
  install -m 0644 "$REPO_ROOT/infra/firewall/host-input.nft" \
    /usr/local/sbin/host-input.nft
  # The installed copy lives outside the repo, so pin its defaults explicitly.
  sed -i \
    -e "s|^ENV_FILE=.*|ENV_FILE=\"\${ENV_FILE:-$REPO_ROOT/.env}\"|" \
    -e 's|^NFT_TEMPLATE=.*|NFT_TEMPLATE="${NFT_TEMPLATE:-/usr/local/sbin/host-input.nft}"|' \
    /usr/local/sbin/honeypot-fw.sh

  install -m 0644 "$REPO_ROOT/infra/firewall/honeypot-fw.service" \
    /etc/systemd/system/honeypot-fw.service
  sed -i "s|/opt/iot-honeypot|$REPO_ROOT|g" /etc/systemd/system/honeypot-fw.service
  systemctl daemon-reload
  systemctl enable honeypot-fw.service
  systemctl restart honeypot-fw.service
  if systemctl is-active --quiet honeypot-fw.service; then
    info "honeypot-fw.service active (re-applies after every docker restart)"
  else
    warn "honeypot-fw.service failed: journalctl -u honeypot-fw.service -n 50"
  fi
else
  info "skipped (--no-firewall) - decoys will NOT be isolated"
fi

# ---------------------------------------------------------------------------
log "6/7 image pull (pinned tags)"
COWRIE_IMAGE="${COWRIE_IMAGE:-cowrie/cowrie:3.1.10}"
OPENCANARY_IMAGE="${OPENCANARY_IMAGE:-thinkst/opencanary:0.9.10}"
MOSQUITTO_IMAGE="${MOSQUITTO_IMAGE:-eclipse-mosquitto:2.0.23}"
ALPINE_IMAGE="${ALPINE_IMAGE:-alpine:3.22}"
if docker info >/dev/null 2>&1; then
  for image in "$COWRIE_IMAGE" "$OPENCANARY_IMAGE" "$MOSQUITTO_IMAGE" "$ALPINE_IMAGE"; do
    [[ -n "${image:-}" ]] || continue
    info "pulling $image"
    docker pull -q "$image" >/dev/null || warn "could not pull $image"
  done
  # Two images are built here rather than pulled: Conpot 1.0.0 (pinned upstream
  # tag) and the MQTT sensor fleet.
  info "building local decoy images (conpot ${CONPOT_VERSION:-1.0.0}, mqtt fleet)"
  docker compose --profile core build || warn "local image build failed (see output above)"
else
  warn "docker daemon not reachable; skipping pulls"
fi

# ---------------------------------------------------------------------------
log "7/7 isolation"
if [[ "$DO_VERIFY" -eq 1 ]]; then
  "$REPO_ROOT/infra/verify_isolation.sh" || warn "isolation check did not pass"
else
  info "run: sudo infra/verify_isolation.sh"
fi

cat <<EOF

Next steps
----------
1. Review .env: set LAB_CIDR to your lab VLAN and DECOY_BIND_IP to the
   lab-facing interface address.
2. Move the admin SSH listener off port 22 before starting Cowrie:
       sudo sed -i 's/^#\?Port .*/Port ${MGMT_SSH_PORT}/' /etc/ssh/sshd_config
       sudo systemctl restart ssh
   Verify from a second terminal BEFORE closing your current session.
3. Install the local model: sudo infra/setup_ollama.sh
4. Start the decoys: docker compose --profile core up -d
   Then follow docs/phase1-decoys.md (probe from a second host, verify the
   source IP in every decoy's log).
5. Isolation proof: sudo infra/verify_isolation.sh

EOF
