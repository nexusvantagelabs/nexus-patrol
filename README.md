# Nexus Patrol

[![CI & Privacy Audit](https://github.com/nexusvantagelabs/nexus-patrol/actions/workflows/ci.yml/badge.svg)](https://github.com/nexusvantagelabs/nexus-patrol/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)

**Sleep better knowing your VPS is protected, backed up, and healthy.**

Nexus Patrol is a lightweight, privilege-separated VPS operations, backup resilience, and intrusion-response console. Built with FastAPI + vanilla HTML/CSS/JS (only 3 Python dependencies: `fastapi`, `uvicorn`, `psutil` — zero Node build step, minimal RAM footprint).

---

## Preview

### Overview & Live Telemetry
![Nexus Patrol Overview](docs/screenshots/overview.png)

### Threat & Intrusion Defense (CrowdSec + SSH Campaigns + Anti-Lockout Bans)
![Nexus Patrol Threats](docs/screenshots/threats.png)

### Security Updates & CVE Triage (CISA KEV + Ubuntu USN)
![Nexus Patrol Security Updates](docs/screenshots/updates.png)

> All screenshots above are captured using built-in `--demo` mode with synthetic RFC 5737 data.

---

## Key Features

* **Live Telemetry & 48h History:** Real-time CPU, memory, swap, disk allocation, network throughput, and top processes backed by a lightweight local SQLite store (`telemetry.db`).
* **Fleet & Services:** Monitors configurable `systemd` units and Docker containers grouped by stack, with health-check status.
* **Threat & Intrusion Response:**
  * Live **CrowdSec** active bans & alert log + **Fail2Ban** jail status.
  * Persistent 90-day SQLite SSH failed-attempt ledger with **Distributed Brute-Force / Coordinated Campaign** detection (`/24` & IPv6 `/32` bursts).
  * Nginx web exploit probe detector (`/.env`, `wp-login`, `phpunit`, RCE patterns).
  * One-click **Ban IP / Ban Subnet / Unban** with built-in **anti-lockout guards** (blocks banning loopback, RFC1918, Tailscale CGNAT, detected host IPs, active client IP, and recent accepted SSH owner IPs).
* **Security Updates & CVE Triage:** Live `apt list --upgradable`, reboot-required detection, **CISA KEV** + **Ubuntu USN** advisory feeds, plain-English per-package risk explanations, and safe non-interactive `apt-get upgrade`.
* **Restic Backups & Safe Staged Restore:** Tracks local and off-site (`rclone`) Restic repositories, snapshot history, quota caps, and non-destructive **Stage Restore** to `/var/backups/restore-staging/` (never overwrites live files).
* **Alerts Center & Plain-English Advisor:** Turns raw signals into actionable cards with meaning, pros/cons, and risk-if-ignored.
* **Crons & Timers:** Unified view of user crontabs, `/etc/cron.d`, periodic jobs, and `systemd` timers with upcoming schedule distribution.
* **3 Themes + Operator Handbook:** Slate (default), Dark, and Light themes with responsive desktop/tablet/mobile layouts.

---

## Security & Privilege Separation

Nexus Patrol is designed to **never** expose root credentials to the web process or listen on the public internet by default:

1. **Private Network Binding Only:** `app/runner.py` binds strictly to `127.0.0.1:8090` and your detected Tailscale IPv4 address (never `0.0.0.0`).
2. **Unprivileged Web Process:** `vps-dashboard.service` runs as a non-root user with `ProtectSystem=strict` and `PrivateTmp=true`. It cannot read `/root/.config/rclone`, Restic passwords, or host secrets.
3. **Root Collector Timer:** A separate `vps-dashboard-collect.timer` (every 5 minutes) collects non-secret, redacted metadata and writes an atomic `/var/lib/vps-dashboard/status.json`.
4. **Allowlisted Action Bridge:** Privileged triggers (refresh, manual backup, staged restore, APT update, CrowdSec ban) pass through `/usr/local/sbin/vps-dashboard-action` with a narrow `sudoers` rule that accepts **only** fixed action tokens and dispatches static `systemd` units in PID 1's clean mount namespace.
5. **Strong Session Auth:** Salted PBKDF2-HMAC-SHA256 (`200,000` iterations) stored in mode-`0600` `.auth.json`, signed `HttpOnly` `SameSite=Lax` cookies, and per-IP brute-force rate limiting.

See [SECURITY.md](SECURITY.md) for the full threat model and reporting policy.

---

## Requirements

* **OS:** Ubuntu 22.04+ / Debian 12+ with `systemd`
* **Python:** 3.10+ (`python3-venv`)
* **Optional integrations** (gracefully skipped if not installed):
  * `tailscale` (for automatic Tailnet binding)
  * `docker` (for container fleet view)
  * `crowdsec` / `fail2ban` (for intrusion telemetry & one-click bans)
  * `restic` + `rclone` (for local & off-site backup vaults and staged restores)
  * `nginx` (for web exploit probe parsing)

---

## Try Demo Mode (No Root Required)

Preview the full interface locally with synthetic data (no real host files touched):

```bash
git clone https://github.com/nexusvantagelabs/nexus-patrol.git
cd nexus-patrol
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m app.runner --demo
# Open http://127.0.0.1:8090
```

---

## Quickstart (Production VPS)

```bash
git clone https://github.com/nexusvantagelabs/nexus-patrol.git
cd nexus-patrol
cp config.example.json config.json
# Edit config.json to list your services, Docker stacks, and backup paths
nano config.json

# Run the installer (creates .venv, systemd units, sudoers bridge, and admin login)
sudo bash install.sh
```

After installation, access Nexus Patrol at:
* **Localhost:** `http://127.0.0.1:8090`
* **Tailscale:** `http://<your-tailscale-ip>:8090`

### Managing Credentials

To create or reset the admin password at any time:

```bash
.venv/bin/python -m app.auth
```

---

## Configuration (`config.json`)

`config.json` is gitignored so your server-specific services and paths stay private. Start from `config.example.json`:

* `services`: List of `systemd` units to monitor (`core`, `security`, `app`, `optional`).
* `docker_stacks`: Substring matchers to group Docker containers into logical stacks.
* `local_backup_dirs`: Local directories scanned for archive files.
* `protected_ips`: Extra IPv4/IPv6 addresses or CIDRs to protect from CrowdSec bans (local interface IPs, RFC1918, and Tailscale CGNAT are always protected automatically).
* `notifications`: Optional paths to local `whatsapp_bin` / `telegram_bin` dispatchers for OTP login or CLI escalation.

### Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `VPS_DASHBOARD_PORT` | `8090` | Listening port |
| `VPS_DASHBOARD_BIND_HOSTS` | *(auto: 127.0.0.1 + Tailscale)* | Comma-separated bind IPs (`0.0.0.0` is always rejected) |
| `NEXUS_PATROL_CONFIG` | `./config.json` | Path to configuration file |
| `NEXUS_PATROL_PROTECTED_IPS` | *(empty)* | Extra comma-separated IPs/CIDRs protected from bans |

---

## CLI (`vps-ops-cli`)

The installer places `vps-ops-cli` in `/usr/local/bin/vps-ops-cli` for scripted checks and incident response:

```bash
vps-ops-cli status
vps-ops-cli threats
vps-ops-cli updates
vps-ops-cli ban 203.0.113.42 --duration 24h --reason manual-block
vps-ops-cli unban 203.0.113.42
```

---

## License

Copyright © 2027 Nexus Vantage Labs. Licensed under the [Apache License 2.0](LICENSE).
