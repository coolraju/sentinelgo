# securityagent — Linux agent (Go)

A single static binary. Event-driven, runs as a non-root systemd service,
OS-capped at 10% CPU / 100 MB RAM. No runtime dependencies.

```
cmd/securityagent      entrypoint + goroutine supervision
internal/config        the one YAML file
internal/model         frozen JSON payload shapes
internal/logwatch      inotify tail of auth.log + SSH brute-force detection
internal/health        /proc + gopsutil sampling, TCP port probes, heartbeat
internal/reporter      outbound webhooks: heartbeat + async alert queue, backoff, disk buffer
internal/accesslog     tail nginx/apache access logs, per-IP request-flood detection
internal/telegram      direct Telegram alerts (independent of any dashboard)
```

**Push-only.** The agent opens no listening socket, polls nothing, and is
never called back by the dashboard. It sends two outbound webhooks and
nothing else: `POST /api/v1/heartbeat` (health snapshot) and
`POST /api/v1/events` (alerts). It learns it is unauthorised or over-plan
purely from the HTTP status those POSTs return (`401` / `402`).

## Why a binary

The detection thresholds and rules are product IP. A compiled binary keeps
them out of casual view (unlike shell, which is readable on disk), needs no
`bash`/`curl`/`inotify-tools`/`ss` on the host, and cross-compiles to any
Linux arch. It is *not* secrecy — a determined analyst with a decompiler can
still reconstruct logic — but it is the industry-normal posture for a
monitoring agent.

## Build

```bash
make all            # dist/securityagent-linux-amd64 + -arm64 (static, stripped)
make dist           # + SHA256SUMS
```

Requires Go 1.23+. Nothing else. `CGO_ENABLED=0`, so the binaries are fully
static and portable across distros.

## Supported systems

Tuned for **Debian and Ubuntu** (amd64 or arm64, systemd). It is not
Ubuntu-only, but SSH detection depends on where the distro writes its SSH log.

| Part | Debian / Ubuntu | RHEL, CentOS, Alma, Rocky, Fedora, Amazon Linux | Other Linux |
|------|-----------------|-----------------------------------------------|-------------|
| CPU, memory, disk, bandwidth, port checks | works | works | works |
| Telegram alerts, optional dashboard | works | works | works |
| SSH attack detection | works (`/var/log/auth.log`) | **not out of the box** — SSH logs go to `/var/log/secure`, which only root can read | needs a text SSH log (see below) |
| Web flood detection | works (nginx and Apache default paths) | nginx works; for Apache add `/var/log/httpd/access_log` to `access_log.paths` | set `access_log.paths` |

Notes:

- The agent reads a **text log file**, not journald. A minimal Debian 12 or
  Arch install may have no `/var/log/auth.log`; install `rsyslog` to create it.
- On RHEL-family systems, point `logs.auth_log` at `/var/log/secure` **and**
  give the `securityagent` user read access to it.
- Needs **systemd**; the installer and service unit do not support OpenRC
  (e.g. Alpine).
- Both the classic `sshd[pid]:` and the newer `sshd-session[pid]:` (OpenSSH 9.8+)
  log formats are recognised.
- Tested with sample log lines and a local test receiver, not yet on every
  distro. Check with `sudo tail /var/log/auth.log` that SSH lines are present.

## Install (on the target Linux host)

```bash
# 1. get the code
git clone https://github.com/coolraju/sentinelgo.git
cd sentinelgo

# 2. build the binary for this server (needs Go 1.23+, see note below)
make build

# 3. install as root: creates the user, installs the binary + systemd unit
sudo ./install.sh            # interactive: asks for agent id, optional dashboard
                             # URL + API key, optional Telegram bot token + chat
                             # id (with a test message), and which TCP ports to
                             # monitor (defaults to the ports already LISTENing)

# 4. start it and watch the log
sudo systemctl start securityagent
journalctl -u securityagent -f
```

### Check that it is running

```bash
sudo systemctl status securityagent       # look for "active (running)"
systemctl is-active securityagent         # prints: active
systemctl is-enabled securityagent        # prints: enabled (starts on boot)
sudo journalctl -u securityagent -f       # live log
sudo journalctl -u securityagent -n 50 --no-pager   # last 50 lines
sudo journalctl -u securityagent | grep '\[alert\]'  # alerts raised so far
```

A healthy start logs `starting (agent_id=…)`, `watching /var/log/auth.log`
and `health monitor started`; with a dashboard configured it also logs
`heartbeat ok (200)`. If it isn't running, `journalctl -u securityagent -n 30`
usually shows why. After editing the config: `sudo systemctl restart securityagent`.

**Go not installed on the server?** Install Go 1.23+ from <https://go.dev/dl/>
(distro packages are often too old), or build elsewhere and copy the binary:

```bash
make all                                   # on your laptop: dist/securityagent-linux-{amd64,arm64}
scp dist/securityagent-linux-amd64 root@server:/root/sentinelgo/securityagent
```

`install.sh` picks up `./securityagent` or `./dist/securityagent-linux-<arch>`.

**Update later**

```bash
cd sentinelgo && git pull && make build
sudo systemctl stop securityagent
sudo install -m0755 securityagent /usr/local/bin/securityagent
sudo systemctl start securityagent       # config.yaml is left untouched
```

`install.sh`:
- creates the `securityagent` system user (group `adm` for auth.log)
- installs the binary to `/usr/local/bin/securityagent`
- writes `/etc/securityagent/config.yaml` (0640, the only editable file)
- installs + enables the hardened systemd unit

`./install.sh --non-interactive` copies `config.example.yaml` unchanged.

### Dashboard is optional

Leave the dashboard URL blank (or `saas.base_url` / `saas.api_key` empty) to
run **standalone**: the agent still detects everything, writes each alert to
the journal (`journalctl -u securityagent | grep '\[alert\]'`) and sends
Telegram alerts if `notify.telegram` is enabled. Set both `saas` values or
neither.

## Config

Everything is tuned in one file, **`/etc/securityagent/config.yaml`**. No
rebuild needed: edit it, then restart.

```bash
sudo nano /etc/securityagent/config.yaml
sudo systemctl restart securityagent
journalctl -u securityagent -n 20 --no-pager    # confirm it started cleanly
```

The file is created by `install.sh` from `config.example.yaml` (which lists
every option with comments). Common changes:

| To change | Edit this |
|-----------|-----------|
| **Ports to monitor** (alert when one stops listening) | `ports.monitor` — a list, e.g. `- 22`, `- 80`, `- 443`, `- 3306`. Any TCP port 1-65535. Set `ports.enabled: false` to turn it off |
| Port alert severity / repeat delay | `ports.severity` (`critical`, `high`, `medium`), `ports.cooldown_seconds` |
| **SSH brute-force sensitivity** | `ssh_bruteforce.max_attempts` (failures) within `window_seconds`; `cooldown_seconds` between repeat alerts |
| **Web flood sensitivity** | `access_log.max_requests` within `window_seconds`; `access_log.paths` to point at your web server's log; `access_log.whitelist` for IPs never alerted on |
| CPU / memory / disk limits | `health.cpu_pct` (sustained `cpu_sustain_seconds`), `health.mem_pct`, `health.disk_pct`; `health.mounts` for which disks to check |
| Bandwidth limit | `health.net_mbps` (`0` = off) |
| **Telegram alerts** | `notify.telegram.enabled`, `bot_token`, `chat_id` (the token can also come from the `SA_TELEGRAM_BOT_TOKEN` and `SA_TELEGRAM_CHAT_ID` environment variables) |
| Dashboard (optional) | `saas.base_url` and `saas.api_key` — set both or leave both empty |
| How often health is checked / reported | `health.check_interval`, `heartbeat.interval` (seconds) |
| Which auth log to read | `logs.auth_log` (default `/var/log/auth.log`) |
| This server's name | `agent.id` |

Example — also watch HTTPS and MySQL, and make SSH alerts stricter:

```yaml
ports:
  enabled: true
  monitor:
    - 22
    - 80
    - 443
    - 3306

ssh_bruteforce:
  max_attempts: 3
  window_seconds: 60
```

A mistake in the file (bad YAML, a port outside 1-65535, only one of the two
dashboard settings) makes the agent refuse to start and print the reason in
`journalctl -u securityagent`.

## What it detects

| rule                          | severity | trigger |
|-------------------------------|----------|---------|
| `ssh_bruteforce`              | high     | ≥ N failed attempts from one IP within the window: failed passwords, plus invalid-user / failed-publickey / dropped-during-auth connections (so it also works with `PasswordAuthentication no`); one count per connection, no double counting |
| `ssh_bruteforce_then_success` | critical | that IP then authenticates within the success window |
| `http_flood`                  | high     | one IP sends > N requests within the window, read from nginx/Apache access logs (query strings are never sent) |
| `health_disk` / `health_memory` | high   | usage over threshold |
| `health_network`              | high     | inbound or outbound traffic over `net_mbps` (loopback excluded) |
| `health_cpu`                  | high     | over threshold, sustained N seconds |
| `port_down` / `port_up`       | config / medium | a monitored TCP port stopped / resumed LISTENing |

Heartbeat (every `heartbeat.interval`s) carries the full resource snapshot
including per-mount disk, network bandwidth delta, and per-port status.

## Guarantees

- **Bounded memory** — per-IP sliding windows are pruned on every write and
  a sweep drops stale IPs each minute; safe under sustained attack.
- **Doesn't lose alerts to a dashboard outage** — alerts queue on a background
  goroutine, retry with exponential backoff, then buffer to `saas.spool_dir`
  (capped at 1000) and are re-sent every minute. Only payloads the dashboard
  rejects as invalid (400/404/422) are dropped. In standalone mode there is
  nothing to buffer; alerts go to the journal and Telegram.
- **Detection never blocks on the network** — the heartbeat POST and the
  alert sender run on their own goroutines.
- **Can't stress the host** — `CPUQuota=10%`, `MemoryMax=100M` in the unit.
