#!/usr/bin/env bash
set -Eeuo pipefail

APP_NAME="f2b-manager"
SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BIN_PATH="/usr/local/sbin/${APP_NAME}"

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
  echo "This installer supports Ubuntu only (22.04, 24.04, and 26.04 LTS)." >&2
  exit 1
fi
if [[ "${VERSION_ID:-}" != "22.04" && "${VERSION_ID:-}" != "24.04" && "${VERSION_ID:-}" != "26.04" ]]; then
  echo "Supported Ubuntu versions: 22.04, 24.04, and 26.04 LTS." >&2
  exit 1
fi

if [[ ! -r "${SOURCE_DIR}/src/f2b_manager.py" ]]; then
  echo "Application source not found." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y fail2ban python3

install -D -m 0755 "${SOURCE_DIR}/src/f2b_manager.py" "${BIN_PATH}"

# Do not enable or rewrite any jail automatically. This avoids locking out
# administrators when SSH ports, log backends, or trusted IPs are unknown.
systemctl enable --now fail2ban

echo "Installed ${APP_NAME}."
echo "Check: sudo ${APP_NAME} status"
echo "Existing Fail2Ban jail configuration was not modified."
echo "Review SSH protection separately before enabling or changing the sshd jail."
