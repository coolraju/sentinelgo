#!/usr/bin/env bash
# Installs the securityagent .deb that matches this server's CPU architecture.
# Put this script next to the .deb files and run:  sudo ./install.sh
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo $0" >&2; exit 1; }
command -v apt-get >/dev/null && command -v dpkg >/dev/null \
  || { echo "this installer supports Debian/Ubuntu only" >&2; exit 1; }

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARCH="$(dpkg --print-architecture)"
case "$ARCH" in
  amd64|arm64) ;;
  *) echo "unsupported architecture: $ARCH (need amd64 or arm64)" >&2; exit 1 ;;
esac

# newest matching package next to this script
DEB="$(ls -1 "$DIR"/securityagent_*_"${ARCH}".deb 2>/dev/null | sort -V | tail -n1 || true)"
[ -n "$DEB" ] || { echo "no securityagent_*_${ARCH}.deb found in $DIR" >&2; exit 1; }

echo ">> architecture: $ARCH"
echo ">> installing:   $(basename "$DEB")"
apt-get install -y "$DEB"

cat <<'MSG'

Installed. Next:
  1. nano /etc/securityagent/config.yaml     (agent.id, saas.*, notify.telegram)
  2. systemctl start securityagent
  3. journalctl -u securityagent -f
MSG
