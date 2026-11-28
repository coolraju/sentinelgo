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
    echo "   ── Telegram alerts (optional) ─────────────────────"
    echo "   Create a bot with @BotFather for the token; get your chat id from"
    echo "   @userinfobot (a group id is negative). Leave blank to skip."
    TG_TOKEN=""; TG_CHAT=""
    printf '   Telegram bot token (input hidden, blank = skip): '
    read -rs TG_TOKEN </dev/tty || true; echo
    if [ -n "$TG_TOKEN" ]; then
      if ! [[ "$TG_TOKEN" =~ ^[0-9]+:[A-Za-z0-9_-]+$ ]]; then
        echo "   !! that doesn't look like a bot token (expected 123456:ABC-xyz) — Telegram skipped" >&2
        TG_TOKEN=""
      else
        TG_CHAT="$(ask 'Telegram chat id' '')"
        if ! [[ "$TG_CHAT" =~ ^-?[0-9]+$ ]]; then
          echo "   !! chat id must be a number like 123456789 or -1001234567890 — Telegram skipped" >&2
          TG_TOKEN=""; TG_CHAT=""
        fi
      fi
    fi
    if [ -n "$TG_TOKEN" ] && command -v curl >/dev/null; then
      if [ "$(ask 'Send a test message now? (y/n)' 'y')" = "y" ]; then
        # token goes via stdin config, not argv, so it isn't visible in `ps`
        if printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$TG_TOKEN" | \
           curl -fsS -m 10 -K - -d "chat_id=${TG_CHAT}" \
                --data-urlencode "text=securityagent on $(hostname -s): Telegram alerts are working" \
                -o /dev/null 2>/dev/null; then
          echo "   test message sent — check Telegram"
        else
          echo "   !! test message FAILED (wrong token/chat id, or you haven't pressed Start on the bot)." >&2
          echo "      Settings are saved anyway; fix them in ${CONF_DIR}/config.yaml" >&2
        fi
      fi
    fi

    echo
    echo "   ── port monitoring ────────────────────────────────"
    SUGGEST="$(detect_listening_ports)"; SUGGEST="${SUGGEST:-22}"
    echo "   currently listening: ${SUGGEST}"
    PORTS="$(ask 'TCP ports to keep monitored (space-separated, blank = none)' "$SUGGEST")"

    tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT
    # values passed via the environment so backslashes/quotes aren't interpreted
    SA_ID="$AGENT_ID" SA_URL="$BASE_URL" SA_KEY="$API_KEY" SA_PORTS="$PORTS" \
    SA_TG_TOKEN="$TG_TOKEN" SA_TG_CHAT="$TG_CHAT" awk '
      function q(v) { gsub(/\\/, "\\\\", v); gsub(/"/, "\\\"", v); return "\"" v "\"" }
      /^[^ #]/ { in_tg=0 }
      /^  telegram:/ { in_tg=1 }
      in_tg && /^    enabled:/   && ENVIRON["SA_TG_TOKEN"] != "" { print "    enabled: true"; next }
      in_tg && /^    bot_token:/ && ENVIRON["SA_TG_TOKEN"] != "" { print "    bot_token: " q(ENVIRON["SA_TG_TOKEN"]); next }
      in_tg && /^    chat_id:/   && ENVIRON["SA_TG_TOKEN"] != "" { print "    chat_id: " q(ENVIRON["SA_TG_CHAT"]); next }
      /^  id:/      && !gid  { print "  id: " q(ENVIRON["SA_ID"]); gid=1; next }
      /^  base_url:/ && !gurl { print "  base_url: " q(ENVIRON["SA_URL"]); gurl=1; next }
      /^  api_key:/  && !gkey { print "  api_key: " q(ENVIRON["SA_KEY"]); gkey=1; next }
      /^  monitor:/  && !gp {
        gp=1
        print "  monitor:"
        n=split(ENVIRON["SA_PORTS"], a, /[ ,]+/)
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
