#!/usr/bin/env bash
# install.sh — deploy the securityagent binary on a Linux host. Run as root.
#
#   sudo ./install.sh                    interactive (prompts for id/keys/ports)
#   sudo ./install.sh --non-interactive   copy config.example.yaml as-is
#
# Expects ./dist/securityagent-linux-<arch> (run `make all` first) OR a
# `securityagent` binary next to this script.
set -euo pipefail

BIN_DST=/usr/local/bin/securityagent
CONF_DIR=/etc/securityagent
UNIT=/etc/systemd/system/securityagent.service
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INTERACTIVE=1
[ "${1:-}" = "--non-interactive" ] && INTERACTIVE=0

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

# --- locate the binary for this architecture ------------------------------
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) goarch=amd64 ;;
  aarch64|arm64) goarch=arm64 ;;
  *) echo "unsupported arch: $arch" >&2; exit 1 ;;
esac
BIN_SRC=""
for c in "${SRC}/dist/securityagent-linux-${goarch}" "${SRC}/securityagent" "${SRC}/dist/securityagent"; do
  [ -x "$c" ] && { BIN_SRC="$c"; break; }
done
[ -n "$BIN_SRC" ] || { echo "no binary found — run 'make build' first (needs Go 1.23+)" >&2; exit 1; }

ask() { local p="$1" d="$2" a; read -rp "   ${p} [${d}]: " a </dev/tty || true; printf '%s' "${a:-$d}"; }
detect_listening_ports() {
  command -v ss >/dev/null && \
    ss -H -ltn 2>/dev/null | awk '{print $4}' | sed -E 's/.*[:.]([0-9]+)$/\1/' \
      | sort -un | paste -sd' ' -
}

echo ">> creating system user 'securityagent'"
id securityagent >/dev/null 2>&1 || \
  useradd --system --no-create-home --shell /usr/sbin/nologin \
          --home-dir /var/lib/securityagent securityagent
usermod -aG adm securityagent   # read /var/log/auth.log on Debian/Ubuntu

echo ">> installing binary -> ${BIN_DST}"
install -m 0755 -o root -g root "$BIN_SRC" "$BIN_DST"

echo ">> state directory"
install -d -o securityagent -g securityagent -m 0750 /var/lib/securityagent

echo ">> config"
mkdir -p "${CONF_DIR}"
if [ -f "${CONF_DIR}/config.yaml" ]; then
  echo "   ${CONF_DIR}/config.yaml exists; left untouched"
else
  install -m 0640 -o root -g securityagent "${SRC}/config.example.yaml" "${CONF_DIR}/config.yaml"
  if [ "$INTERACTIVE" -eq 1 ]; then
    echo
    echo "   ── agent registration ─────────────────────────────"
    AGENT_ID="$(ask 'Agent id (must match the dashboard)' "$(hostname -s)")"
    echo "   (leave the dashboard URL blank to run standalone: journal + Telegram only)"
    BASE_URL="$(ask 'SaaS base URL (blank = no dashboard)' '')"
    if [ -n "$BASE_URL" ]; then
      API_KEY="$(ask 'Per-agent API key' '')"
      [ -n "$API_KEY" ] || { echo "API key required when a dashboard URL is set" >&2; exit 1; }
    else
      API_KEY=""
    fi
    echo
    echo "   ── port monitoring ────────────────────────────────"
    SUGGEST="$(detect_listening_ports)"; SUGGEST="${SUGGEST:-22}"
    echo "   currently listening: ${SUGGEST}"
    PORTS="$(ask 'TCP ports to keep monitored (space-separated, blank = none)' "$SUGGEST")"

    tmp="$(mktemp)"
    awk -v id="$AGENT_ID" -v url="$BASE_URL" -v key="$API_KEY" -v ports="$PORTS" '
      /^  id:/      && !gid  { print "  id: \"" id "\""; gid=1; next }
      /^  base_url:/ && !gurl { print "  base_url: \"" url "\""; gurl=1; next }
      /^  api_key:/  && !gkey { print "  api_key: \"" key "\""; gkey=1; next }
      /^  monitor:/  && !gp {
        gp=1
        print "  monitor:"
        n=split(ports, a, /[ ,]+/)
        for (i=1;i<=n;i++) if (a[i] ~ /^[0-9]+$/) print "    - " a[i]
        skiplist=1; next
      }
      skiplist && /^    - / { next }
      { skiplist=0; print }
    ' "${CONF_DIR}/config.yaml" > "$tmp"
    install -m 0640 -o root -g securityagent "$tmp" "${CONF_DIR}/config.yaml"
    rm -f "$tmp"
    echo "   wrote ${CONF_DIR}/config.yaml"
  else
    echo "   wrote ${CONF_DIR}/config.yaml — EDIT agent.id, saas.*, ports.monitor"
  fi
fi

echo ">> systemd unit"
install -m 0644 "${SRC}/systemd/securityagent.service" "$UNIT"
systemctl daemon-reload
systemctl enable securityagent.service

echo
echo "Done."
"$BIN_DST" --version
echo "Start:  systemctl start securityagent"
echo "Logs:   journalctl -u securityagent -f"
