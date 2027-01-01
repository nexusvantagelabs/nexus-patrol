# Nexus Patrol — Full Installation & Setup Guide

Step-by-step guide to deploy **Nexus Patrol** on a fresh or existing Ubuntu (22.04+) / Debian (12+) VPS with full privilege separation.

> Want to preview the UI on your laptop first without touching a server? Run `.venv/bin/python -m app.runner --demo` and open `http://127.0.0.1:8090`.

---

## 1. Prerequisites

Install base dependencies on your VPS:

```bash
sudo apt update
sudo apt install -y python3 python3-venv git curl jq restic rclone
```

Optional (recommended) security & networking tools — Nexus Patrol detects each automatically and skips any that aren't installed:

* **Tailscale** (strongly recommended for private access with zero public ports):
  ```bash
  curl -fsSL https://tailscale.com/install.sh | sh
  sudo tailscale up
  ```
* **CrowdSec + Firewall Bouncer** (for active intrusion detection & one-click IP/subnet bans):
  ```bash
  curl -s https://install.crowdsec.net | sudo sh
  sudo apt install -y crowdsec crowdsec-firewall-bouncer-nftables
  ```
* **Fail2Ban** (optional extra SSH/service jail visibility):
  ```bash
  sudo apt install -y fail2ban
  ```

---

## 2. Clone & Configure Nexus Patrol

Clone the repo as a **non-root user** (for example `ops` or `ubuntu`):

```bash
git clone https://github.com/nexusvantagelabs/nexus-patrol.git
cd nexus-patrol
cp config.example.json config.json
nano config.json
```

Key fields in `config.json` (gitignored so your real server setup stays private):

* `services` — `systemd` units you want monitored (`nginx`, `docker`, `postgresql`, `crowdsec`, etc.).
* `docker_stacks` — substring matchers to group containers into logical stacks.
* `local_backup_dirs` — local folders scanned for `.tar.gz`, `.sql`, `.zip`, etc.
* `protected_ips` — extra IPv4/IPv6 addresses or CIDRs that can **never** be banned (host IPs, RFC1918 LANs, Tailscale CGNAT, and recent owner SSH IPs are always auto-protected).
* `notifications` — optional local paths to WhatsApp/Telegram dispatchers for OTP login or `vps-ops-cli escalate`.

---

## 3. Run the Installer

```bash
sudo bash install.sh
```

What `install.sh` does automatically:

1. Creates `.venv` and installs the 3 Python dependencies (`fastapi`, `uvicorn`, `psutil`).
2. Copies `config.example.json` → `config.json` if missing.
3. Installs the root-owned collector & allowlisted action scripts to `/usr/local/sbin/` and `/usr/local/bin/vps-ops-cli`.
4. Installs a narrow `/etc/sudoers.d/vps-dashboard` rule (fixed action tokens only — zero arbitrary shell execution).
5. Templates and enables `vps-dashboard.service` (as your non-root user with `ProtectSystem=strict`) and `vps-dashboard-collect.timer` (every 5 minutes).
6. Prompts you to create your initial admin login in `.auth.json` (mode `0600`, PBKDF2-HMAC-SHA256 with 200k iterations).
7. Runs the first collector snapshot and starts Nexus Patrol.

---

## 4. Access the Console Privately

Nexus Patrol **never binds to `0.0.0.0`**:

* **Over Tailscale:** `http://<your-tailscale-ip>:8090`
* **Via SSH tunnel (if not using Tailscale):**
  ```bash
  ssh -L 8090:127.0.0.1:8090 <user>@<your-vps-ip>
  # Then open http://127.0.0.1:8090
  ```

---

## 5. Set Up Local Restic Backups

1. Create a strong random backup password (store a copy offline in your password manager!):
   ```bash
   sudo mkdir -p /root/.config/restic /etc/restic /var/backups/restic
   sudo sh -c 'openssl rand -base64 32 > /root/.config/restic/password'
   sudo chmod 600 /root/.config/restic/password
   ```
2. Create an excludes file so caches and dependencies don't bloat backups:
   ```bash
   sudo tee /etc/restic/excludes.txt >/dev/null <<'EOF'
   **/node_modules
   **/.venv
   **/__pycache__
   **/.cache
   **/.npm
   **/Trash
   /var/backups/restic
   /var/backups/restore-staging
   EOF
   ```
3. Initialize the local Restic repository:
   ```bash
   sudo RESTIC_PASSWORD_FILE=/root/.config/restic/password \
     restic -r /var/backups/restic init
   ```

Next, follow **[CLOUD_BACKUP_SETUP.md](CLOUD_BACKUP_SETUP.md)** to add your encrypted off-site cloud vault (70+ providers: B2, R2, S3, Wasabi, Hetzner, Google Drive, OneDrive, Dropbox, Nextcloud, SFTP, and more) and daily automated backup cron.

---

## 6. Optional: Connect to a Nexus Desk OS *VPS Patrol* War Room

If you run **[Nexus Desk OS](https://github.com/nexusvantagelabs/nexusdesk-os)** on the same VPS:

1. Create a dedicated War Room named **`VPS Patrol`**.
2. Pass `SHARED_BAN_GROUP=<your-agent-group>` during install if multiple agent OS users should be allowed guarded CrowdSec bans:
   ```bash
   sudo SHARED_BAN_GROUP=<your-agent-group> bash install.sh
   ```
3. Give your agents access to `/usr/local/bin/vps-ops-cli` (`status`, `threats`, `updates`, `ban`, `unban`, `trigger-backup`).
4. Set a recurring War Room alarm/cron (for example, every 6 hours) so your Sentinel agent checks `vps-ops-cli status` and alerts you on spikes, stale backups, or expiring SSL.

---

## 7. Common Day-2 Commands

```bash
# Check service & timer status
sudo systemctl status vps-dashboard.service vps-dashboard-collect.timer

# View web UI logs
sudo journalctl -u vps-dashboard.service -n 50 --no-pager

# View collector logs
sudo journalctl -u vps-dashboard-collect.service -n 50 --no-pager

# Rotate/reset admin password
.venv/bin/python -m app.auth

# Pull updates and reinstall cleanly
git pull && sudo bash install.sh
```
