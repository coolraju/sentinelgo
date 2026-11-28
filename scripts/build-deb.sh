#!/usr/bin/env bash
# Build .deb packages (amd64 + arm64) for Debian/Ubuntu. Needs GNU tar and
# python3. Run `make all` first.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${VERSION:-1.0.0}"
TAR="$(command -v gtar || command -v tar)"
OUT=dist; mkdir -p "$OUT"

for arch in amd64 arm64; do
  bin="dist/securityagent-linux-${arch}"
  [ -f "$bin" ] || { echo "missing $bin — run 'make all'" >&2; exit 1; }
  W="$(mktemp -d)"; ROOT="$W/root"; CTL="$W/control"
  mkdir -p "$ROOT/usr/bin" "$ROOT/etc/securityagent" "$ROOT/lib/systemd/system" "$CTL"

  install -m 0755 "$bin" "$ROOT/usr/bin/securityagent"
  install -m 0640 config.example.yaml "$ROOT/etc/securityagent/config.yaml"
  sed 's#/usr/local/bin/securityagent#/usr/bin/securityagent#' systemd/securityagent.service \
    > "$ROOT/lib/systemd/system/securityagent.service"
  chmod 0644 "$ROOT/lib/systemd/system/securityagent.service"

  size=$(du -sk "$ROOT" | cut -f1)
  cat > "$CTL/control" <<CTRL
Package: securityagent
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${arch}
Depends: systemd
Installed-Size: ${size}
Maintainer: securityagent <admin@example.com>
Description: SSH brute-force and host-health monitoring agent
 Watches auth.log for SSH brute-force, samples CPU/memory/disk, probes TCP
 ports, and reports to the dashboard and Telegram.
CTRL
  echo "/etc/securityagent/config.yaml" > "$CTL/conffiles"

  cat > "$CTL/postinst" <<'S'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  id securityagent >/dev/null 2>&1 || \
    useradd --system --no-create-home --shell /usr/sbin/nologin \
            --home-dir /var/lib/securityagent securityagent
  usermod -aG adm securityagent    # read /var/log/auth.log
  install -d -o securityagent -g securityagent -m 0750 /var/lib/securityagent
  chown root:securityagent /etc/securityagent /etc/securityagent/config.yaml
  chmod 0750 /etc/securityagent; chmod 0640 /etc/securityagent/config.yaml
  systemctl daemon-reload || true
  systemctl enable securityagent.service || true
  if grep -q 'REPLACE_WITH_PER_AGENT_API_KEY' /etc/securityagent/config.yaml; then
    echo "securityagent: edit /etc/securityagent/config.yaml, then: systemctl start securityagent"
  else
    systemctl restart securityagent.service || true
  fi
fi
S
  cat > "$CTL/prerm" <<'S'
#!/bin/sh
set -e
if [ "$1" = remove ] || [ "$1" = purge ]; then
  systemctl disable --now securityagent.service >/dev/null 2>&1 || true
fi
S
  cat > "$CTL/postrm" <<'S'
#!/bin/sh
set -e
systemctl daemon-reload >/dev/null 2>&1 || true
if [ "$1" = purge ]; then
  rm -rf /var/lib/securityagent /etc/securityagent
  userdel securityagent >/dev/null 2>&1 || true
fi
S
  chmod 0755 "$CTL"/postinst "$CTL"/prerm "$CTL"/postrm

  tf=(--owner=0 --group=0 --numeric-owner --format=gnu)
  "$TAR" "${tf[@]}" -czf "$W/data.tar.gz"    -C "$ROOT" .
  "$TAR" "${tf[@]}" -czf "$W/control.tar.gz" -C "$CTL"  .
  echo "2.0" > "$W/debian-binary"

  deb="$OUT/securityagent_${VERSION}_${arch}.deb"
  rm -f "$deb"
  # write the ar container by hand so no symbol table is added (dpkg rejects it)
  python3 - "$W" "$deb" <<'PY'
import sys, os
w, out = sys.argv[1:3]
with open(out, "wb") as f:
    f.write(b"!<arch>\n")
    for n in ("debian-binary", "control.tar.gz", "data.tar.gz"):
        d = open(os.path.join(w, n), "rb").read()
        f.write(f"{n+'/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(d):<10}`\n".encode())
        f.write(d + (b"\n" if len(d) % 2 else b""))
PY
  rm -rf "$W"
  echo "built $deb"
done
install -m 0755 scripts/install.sh "$OUT/install.sh"
(cd "$OUT" && shasum -a 256 *.deb > SHA256SUMS)
