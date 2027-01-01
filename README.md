<div align="center">

<img src="docs/logos/nexus-patrol-logo.jpg" alt="Nexus Patrol Logo — Radar Shield" width="420" />

<br />

<img src="docs/social-banner.png" alt="Nexus Patrol — Your VPS Is Under Attack. Know First. Recover Safe." width="100%" />

<br />

[![CI & Privacy Audit](https://github.com/nexusvantagelabs/nexus-patrol/actions/workflows/ci.yml/badge.svg)](https://github.com/nexusvantagelabs/nexus-patrol/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-3_packages-34d399.svg)](requirements.txt)
[![Try Demo](https://img.shields.io/badge/Demo-60s_No_Root-0ea5e9.svg)](#-try-it-in-60-seconds-no-root-required)

**Sleep better knowing your VPS is watched, hardened, backed up off-site, and recoverable without overwriting live files.**

[Try the 60s Demo](#-try-it-in-60-seconds-no-root-required) · [Install Guide](docs/INSTALL_GUIDE.md) · [Cloud Backup Setup](docs/CLOUD_BACKUP_SETUP.md) · [Threat Landscape](#-the-ai-era-threat-landscape) · [Nexus Desk OS War Room](#-companion-to-nexus-desk-os--the-vps-patrol-war-room) · [Screenshots](#-tour-the-console) · [Creator Kit](docs/CREATOR_KIT.md)

</div>

---

## The AI-Era Threat Landscape

A freshly provisioned public VPS begins receiving automated SSH probes and exploit scans within **minutes** of coming online. In the past, that noise came from simple dictionary scripts. Today, **automated reconnaissance, distributed botnets, and agentic AI** have compressed the entire attack lifecycle beyond what manual SSH checks can keep up with.

<img src="docs/threat-landscape.png" alt="Executive Threat Briefing — Global Cyber Threat Trends and 50-Day Exposure Window" width="100%" />

### Four Structural Shifts Every VPS Operator Faces

| Trend | Verified Evidence | What It Means for Your VPS |
| :--- | :--- | :--- |
| **Exploits overtook stolen passwords as #1 vector** | **31%** of confirmed breaches began with vulnerability exploitation (up from **20%** YoY), surpassing credential abuse (**13%**) for the first time in 19 years *(Verizon 2026 DBIR)* | Unpatched Nginx, PHP, OpenSSH, and Docker runtimes are now the primary front door. |
| **Exploitation outpaces patching** | Mean time-to-exploit has compressed to **~−7 days** (in the wild *before* vendor patches ship), while median remediation slipped to **43 days** — and only **26%** of CISA KEVs were fully patched *(Mandiant M-Trends; Verizon 2026 DBIR)* | Waiting for a monthly maintenance window leaves a **~50-day exposure window**. |
| **Public-facing app & AI-assisted discovery surge** | Vulnerability exploitation drove **40%** of incidents, with public-facing app attacks jumping **+44%** as attackers use AI tooling to map targets and discover flaws faster *(IBM X-Force Threat Intelligence Index)* | Hidden `/.env` files, forgotten admin panels, and `0.0.0.0` dashboards get found in minutes. |
| **Relentless high-frequency brute force** | **97%+** of identity attacks are password spray / brute-force attempts; CrowdSec processes **60M+ attack signals daily** globally *(Microsoft Digital Defense Report; CrowdSec)* | A single exposed host routinely absorbs **thousands of automated login and exploit probes per day**, increasingly spread across rotating `/24` subnets to dodge single-IP limits. |

### Why Nexus Patrol Exists

Most solo builders, indie hackers, and small teams are forced to choose between **flying blind over SSH** or installing a **bloated control panel running as `root` on `0.0.0.0`**.

**Nexus Patrol is the disciplined third option:** a razor-light, privilege-separated console (`fastapi`, `uvicorn`, `psutil` — **3 Python dependencies**, zero Node build step) that gives you **machine-speed visibility, runtime intrusion defense, plain-English CVE triage, and provider-independent recovery.**

---

## Companion to Nexus Desk OS — The *VPS Patrol* War Room

**Nexus Patrol** works standalone on any Ubuntu/Debian VPS — and becomes an **autonomous Security Operations Center (SOC)** when paired with **[Nexus Desk OS](https://github.com/nexusvantagelabs/nexusdesk-os)** (*open-source multi-agent operating system by [Nexus Vantage Labs](https://nexusvantagelabs.com)*).

Inside **Nexus Desk OS**, you can spin up a dedicated **War Room** — such as **`VPS Patrol`** — where specialized AI agents (Sentinel, SOC Responder, Patch & Recovery Analyst) collaborate on your server's posture using **self-waking scheduled alarms**, **peer review**, and Nexus Patrol's **strictly guardrailed `vps-ops-cli` bridge**.

<img src="docs/nexus-patrol-warroom-architecture.png" alt="Nexus Patrol x Nexus Desk OS War Room Reference Architecture" width="100%" />

### Why This Pairing Works

* **Zero Root Secret Exposure:** Agents only read redacted `status.json` telemetry via `vps-ops-cli` — never `/root/.config/rclone`, SSH keys, or backup passwords.
* **Hard Anti-Lockout Guardrails:** Even autonomous containment cannot ban your host IP, private LAN, Tailscale CGNAT, or recent owner SSH IPs. Every ban returns a one-line `undo_cmd`.
* **Human-in-the-Loop by Design:** Agents handle repetitive triage, `/24` burst correlation, and morning security digests — **you** retain final approval over OS upgrades, reboots, firewall changes, and staged restore promotions.
* **Flexible Multi-Engine Ops:** Start with a single local model or combine your preferred CLI agents inside one persistent **`VPS Patrol`** War Room with instant WhatsApp/Telegram escalation.

---

## Try It in 60 Seconds (No Root Required)

Want to see the entire UI on your laptop — or record it for a video/article without risking your real server? Run `--demo` mode with 100% synthetic RFC 5737 data:

```bash
git clone https://github.com/nexusvantagelabs/nexus-patrol.git
cd nexus-patrol
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m app.runner --demo
```

Open **http://127.0.0.1:8090** — zero root required, zero real host files touched, zero chance of leaking IPs or secrets.

---

## Tour the Console

### Executive Overview — Operational Readiness at a Glance
One 100-point composite score across compute, disk headroom, fleet health, local vault, off-site vault, and SSL freshness — with live telemetry trends.

![Nexus Patrol Overview](docs/screenshots/overview.png)

### Threat & Intrusion Defense — Stop Attacks Without Locking Yourself Out
Live **CrowdSec** bans & alerts, **Fail2Ban** jails, a 90-day SQLite SSH failed-attempt ledger, **distributed `/24` campaign detection**, Nginx exploit probe tracking, and one-click **Ban IP / Ban Subnet** guarded by automatic anti-lockout rules.

![Nexus Patrol Threat & Intrusion](docs/screenshots/threats.png)

### Alerts Center — Plain-English Risk Advice (No Cryptic Log Jargon)
Every alert tells you **what it means**, the **recommended action**, **pros & trade-offs**, and the **risk if ignored** — turning raw server telemetry into clear decisions.

![Nexus Patrol Alerts Center](docs/screenshots/alerts.png)

### Security Updates & CVE Triage — Patch What Actually Matters
Cross-references live `apt list --upgradable` against **CISA Known Exploited Vulnerabilities (KEV)** and **Ubuntu Security Notices (USN)**, highlights critical stack packages, explains unpatched impact in plain English, and triggers safe non-interactive updates.

![Nexus Patrol Security Updates](docs/screenshots/updates.png)

---

## Why You Can't Rely Only on Your VPS Provider's Backups

Most developers check the *"Enable Automated Backups (+20%/mo)"* box at their VPS provider and assume they're safe. **Until the day they aren't.**

Provider snapshots are great for a quick *"oops, my upgrade broke Ubuntu"* moment — **but they are NOT a disaster recovery strategy.** If your hosting account gets suspended, compromised, hit by a billing glitch, or suffers a datacenter outage, **your backups live inside the exact same blast radius as your server.**

Nexus Patrol treats backups as **independent, encrypted, provider-agnostic resilience** using `restic` + `rclone`:

| Feature | Typical VPS Provider Backups | Nexus Patrol (`restic` + `rclone` 3-2-1) |
| :--- | :--- | :--- |
| **Lives outside your VPS provider?** | ❌ Same provider & account (single point of failure) | ✅ Encrypted off-site vault you own (B2, R2, S3, Hetzner, GDrive, OneDrive, etc.) |
| **Survives account lock / billing issue?** | ❌ No — locked out of server *and* backups | ✅ Yes — restore straight to a brand-new provider |
| **End-to-end encrypted with your key?** | ⚠️ Provider controls storage at rest | ✅ Yes — client-side encrypted by `restic` before upload |
| **Deduplicated & incremental?** | ❌ Usually full VM images / capped slots | ✅ Content-addressed chunks — daily snapshots cost megabytes |
| **Restore a single file safely?** | ❌ Often full-disk rollback (overwrites everything!) | ✅ **Stage Restore** to `/var/backups/restore-staging/` — never overwrites live files |
| **Local + off-site dual-tier?** | ❌ Usually one location | ✅ Fast local vault + off-site cloud vault + quota safety cap |
| **Portable across providers?** | ❌ Locked to provider's proprietary format | ✅ Open `restic` format — works anywhere Linux runs |
| **Monthly cost** | Often +20% of VPS bill forever | Free open-source + storage you already own |

> **Golden rule of recovery:** A backup you don't independently control — and can't inspect without overwriting production — is just a wish.

### Backup Option 1: Local Vault (Fast On-Disk Rollbacks)
Encrypted, deduplicated on-disk `restic` snapshots for instant minute-level rollbacks, retention policy visualization, and local archive tracking.

![Nexus Patrol Local Vault](docs/screenshots/backup-local.png)

### Backup Option 2: Off-Site Cloud Vault (Provider-Independent Safety Net)
Monitors your `rclone`-backed off-site `restic` vault with hard quota safety caps, dedicated OAuth detection (for Google Drive), object counts, and one-click manual sync (**Local**, **Cloud**, or **All**).

![Nexus Patrol Off-Site Cloud Vault](docs/screenshots/backup-gdrive.png)

> 📘 **Works with 70+ cloud providers:**
> * **S3-Compatible:** Backblaze B2, Cloudflare R2, Wasabi, AWS S3, DigitalOcean Spaces, Vultr, Linode, MinIO / Garage / Ceph
> * **Dedicated / Self-Hosted:** Hetzner Storage Box, remote VPS / NAS (SFTP or WebDAV), Nextcloud / ownCloud
> * **Cloud Drives:** Google Drive (private OAuth `client_id`), Microsoft OneDrive, Dropbox, Proton Drive, pCloud, MEGA, Koofr, Box
>
> Follow **[docs/CLOUD_BACKUP_SETUP.md](docs/CLOUD_BACKUP_SETUP.md)** for copy-paste setup examples for every category.

### Safe Staged Recovery & Live Logs (Zero Live Overwrites)
Every restore extracts strictly into `/var/backups/restore-staging/<source>-<id>-<ts>/` with optional `--include` path filtering so you can diff, inspect, and copy back only what you need — **zero accidental nuking of production.**

![Nexus Patrol Recovery & Logs](docs/screenshots/recovery.png)

---

## How Nexus Patrol Protects *Itself* (Privilege Separation)

A server dashboard shouldn't become the weakest link on your server.

```
[Tailnet / Localhost ONLY]      (never binds to 0.0.0.0)
         │
         ▼
[FastAPI Web Server]            (non-root user · ProtectSystem=strict · PrivateTmp=true)
         │                       • Cannot read /root/.config/rclone or restic password
         │                       • PBKDF2-HMAC-SHA256 (200k iters) + signed HttpOnly cookie
         ▼
[Allowlisted Action Bridge]     (/usr/local/sbin/vps-dashboard-action · fixed tokens only)
         │                       • Narrow sudoers rule — zero arbitrary shell execution
         ▼
[Static Systemd Root Workers]   (5m status collector · backup · staged restore · CrowdSec ban)
```

Read the full threat model in [SECURITY.md](SECURITY.md).

---

## Production Quickstart (Ubuntu / Debian)

```bash
git clone https://github.com/nexusvantagelabs/nexus-patrol.git
cd nexus-patrol
cp config.example.json config.json
nano config.json   # Customize monitored services, Docker stacks & backup paths

# Creates .venv, systemd units, narrow sudoers bridge, and prompts for admin login
sudo bash install.sh
```

Access Nexus Patrol privately at:
* **Localhost:** `http://127.0.0.1:8090`
* **Tailscale:** `http://<your-tailscale-ip>:8090`

Reset or rotate the admin password anytime:
```bash
.venv/bin/python -m app.auth
```

### Documentation & Guides

* **[Full Installation & Setup Guide (`docs/INSTALL_GUIDE.md`)](docs/INSTALL_GUIDE.md)** — prerequisites, Tailscale, CrowdSec, local Restic init, Nexus Desk OS War Room wiring, and day-2 commands.
* **[Off-Site Cloud Backup Guide (`docs/CLOUD_BACKUP_SETUP.md`)](docs/CLOUD_BACKUP_SETUP.md)** — **70+ `rclone` providers** (Backblaze B2, Cloudflare R2, Wasabi, AWS S3, Spaces, Vultr, Linode, MinIO/Garage/Ceph, Hetzner Storage Box, NAS/SFTP, Google Drive private OAuth, OneDrive, Dropbox, Proton Drive, pCloud, MEGA, Koofr, Box, Nextcloud/ownCloud), daily cron, retention prune, and bare-metal rebuild.
* **[Security Architecture & Threat Model (`SECURITY.md`)](SECURITY.md)** — least-privilege design, anti-lockout guards, and vulnerability reporting.

### Optional Integrations (Gracefully Skipped If Missing)
* **Tailscale** — automatic private Tailnet binding
* **Docker** — container fleet grouping & health status
* **CrowdSec / Fail2Ban** — live bans, alert logs & guarded containment
* **Restic + Rclone** — dual-tier local & off-site backups + staged restores, with independent **Backup Policy** cards (schedule + hourly/daily/weekly/monthly retention per vault)
* **Nginx** — web exploit probe detection

---

## CLI (`vps-ops-cli`)

Automate checks or emergency containment straight from SSH or cron:

```bash
vps-ops-cli status
vps-ops-cli threats
vps-ops-cli updates
vps-ops-cli ban 203.0.113.42 --duration 24h --reason manual-block
vps-ops-cli unban 203.0.113.42
```

---

## Configuration & Environment

`config.json` is gitignored so your real server topology stays private. Start from `config.example.json`:

| Field / Variable | Default | Purpose |
| :--- | :--- | :--- |
| `services` | core/security list | `systemd` units to monitor |
| `docker_stacks` | db/cache/ingress | Substring rules to group Docker containers |
| `local_backup_dirs` | `/var/backups` | Local archive directories to scan |
| `protected_ips` | `[]` | Extra IPs/CIDRs blocked from bans (host, LAN & Tailscale auto-protected) |
| `VPS_DASHBOARD_PORT` | `8090` | Listening port |
| `VPS_DASHBOARD_BIND_HOSTS` | auto (`127.0.0.1` + Tailscale) | Explicit bind IPs (`0.0.0.0` is always rejected) |
| `NEXUS_PATROL_CONFIG` | `./config.json` | Custom config path |

---

## For Content Creators & Reviewers

Making a video, thread, newsletter, or blog post on self-hosting, DevSecOps, or AI-era VPS security?

We put together a ready-to-use **[Creator & Showcase Kit](docs/CREATOR_KIT.md)** with:
* A 60-second safe screen-recording setup (`--demo` mode — zero real IPs!)
* Ready-made YouTube titles, 60s Short/Reel scripts, and social thread templates
* Free-to-reuse banner (`docs/social-banner.png`) and high-res screenshots (`docs/screenshots/*.png`)

---

## Roadmap

* [ ] Proactive Telegram/WhatsApp alerts (stale backup, disk >85%, SSL <14d, service down)
* [ ] Scheduled monthly `restic check --read-data-subset=5%` verification badge
* [ ] Snapshot file browser (`restic ls`) before staging a restore
* [ ] Public endpoint HTTP uptime probes with latency sparklines
* [ ] One-click Fail2Ban unban parity alongside CrowdSec
* [ ] Exportable HTML/PDF security posture audit report

Have an idea or want to contribute? Check [CONTRIBUTING.md](CONTRIBUTING.md) or open an issue!

---

## License

Copyright © 2027 **Nexus Vantage Labs**. Licensed under the [Apache License 2.0](LICENSE).

<div align="center">

**If Nexus Patrol helps you sleep better about your servers, give it a ⭐ on GitHub — it helps more solo builders discover safe, bloat-free VPS ops.**

</div>
