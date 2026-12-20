#!/usr/bin/env bash
set -Eeuo pipefail

APP_NAME="f2b-manager"
SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BIN_PATH="/usr/local/sbin/${APP_NAME}"
CONFIG_PATH="/etc/fail2ban/jail.d/50-f2b-manager.local"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run with sudo: sudo ./install.sh" >&2
  exit 1
fi

if [[ ! -r /etc/os-release ]]; then
  echo "Cannot identify Linux distribution." >&2
  exit 1
fi
# shellcheck disable=SC1091
. /etc/os-release
if [[ "${ID:-}" != "ubuntu" ]]; then
  echo "This initial installer supports Ubuntu only (22.04/24.04)." >&2
  exit 1
fi
if [[ "${VERSION_ID:-}" != "22.04" && "${VERSION_ID:-}" != "24.04" ]]; then
  echo "Supported Ubuntu versions: 22.04 and 24.04." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y fail2ban python3

install -D -m 0755 "${SOURCE_DIR}/src/f2b_manager.py" "${BIN_PATH}"
install -d -m 0755 /etc/fail2ban/jail.d

if [[ -e "${CONFIG_PATH}" ]]; then
  backup="${CONFIG_PATH}.bak.$(date +%Y%m%d%H%M%S)"
  cp -a "${CONFIG_PATH}" "${backup}"
  echo "Existing managed config backed up to: ${backup}"
fi

cat > "${CONFIG_PATH}" <<'EOF'
# Managed by Fail2Ban Security Manager.
# Review SSH port and logging backend before production use.
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5
backend  = systemd

[sshd]
enabled = true
EOF

systemctl enable --now fail2ban
fail2ban-client reload

echo "Installed ${APP_NAME}."
echo "Check: sudo ${APP_NAME} status"
echo "Review: ${CONFIG_PATH}"
echo "IMPORTANT: verify SSH access and trusted admin IPs before closing this session."
