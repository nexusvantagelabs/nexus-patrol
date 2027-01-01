# Off-Site Cloud Backup Setup (`rclone` + `restic` — 70+ Providers)

Nexus Patrol uses **`rclone` + `restic`** for independent, client-side encrypted, provider-agnostic off-site backups. Any cloud drive, object store, storage box, or self-hosted NAS supported by `rclone` works out of the box — **no Google Drive required**.

> **Golden rule:** Save copies of `/root/.config/restic/password` and `/root/.config/rclone/rclone.conf` in an **offline password manager**. If your VPS or hosting provider vanishes completely, those two files are all you need to rebuild on a brand-new server.

---

## Supported Cloud Providers

Pick whichever fits your budget, compliance needs, or existing subscriptions:

### 1. S3-Compatible Object Storage *(Best for Production & Lowest Cost)*

| Provider | `rclone` Type | Example `remote_root` | Example `remote_repo` | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Backblaze B2** | `b2` | `b2:my-vps-bucket` | `rclone:b2:my-vps-bucket/restic` | Native `restic` favorite; very low storage cost |
| **Cloudflare R2** | `s3` (Cloudflare) | `r2:my-vps-bucket` | `rclone:r2:my-vps-bucket/restic` | **Zero egress fees** — ideal for full restores |
| **Wasabi** | `s3` (Wasabi) | `wasabi:my-vps-bucket` | `rclone:wasabi:my-vps-bucket/restic` | Flat per-TB pricing, no egress fees |
| **AWS S3** | `s3` (AWS) | `s3:my-vps-bucket` | `rclone:s3:my-vps-bucket/restic` | Enterprise standard (supports lifecycle rules) |
| **DigitalOcean Spaces** | `s3` (DigitalOcean) | `do:my-vps-bucket` | `rclone:do:my-vps-bucket/restic` | Simple if already on DigitalOcean |
| **Vultr Object Storage** | `s3` (Other) | `vultr:my-vps-bucket` | `rclone:vultr:my-vps-bucket/restic` | S3 endpoint per region |
| **Linode Object Storage** | `s3` (Other) | `linode:my-vps-bucket` | `rclone:linode:my-vps-bucket/restic` | S3 endpoint per region |
| **MinIO / Garage / Ceph** | `s3` (Minio / Other) | `minio:my-vps-bucket` | `rclone:minio:my-vps-bucket/restic` | 100% self-hosted sovereign object storage |

### 2. Dedicated Backup & Storage Servers *(Best for Multi-TB VPS Fleets)*

| Provider | `rclone` Type | Example `remote_root` | Example `remote_repo` | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Hetzner Storage Box** | `sftp` / `webdav` | `hetzner:backups` | `rclone:hetzner:backups/restic` | Very affordable multi-TB backup space |
| **Remote Linux VPS / NAS** *(Synology, TrueNAS, Unraid)* | `sftp` / `webdav` | `nas:vps-backups` | `rclone:nas:vps-backups/restic` | Zero third-party cloud dependency |

### 3. Consumer & Team Cloud Drives *(Best If You Already Pay for Space)*

| Provider | `rclone` Type | Example `remote_root` | Example `remote_repo` | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Google Drive** *(Google One / Workspace)* | `drive` | `gdrive:` | `rclone:gdrive:restic` | Use your own private OAuth `client_id` (see below) |
| **Microsoft OneDrive** *(Microsoft 365)* | `onedrive` | `onedrive:vps-backups` | `rclone:onedrive:vps-backups/restic` | Headless auth via `rclone authorize "onedrive"` |
| **Dropbox** | `dropbox` | `dropbox:vps-backups` | `rclone:dropbox:vps-backups/restic` | Create a personal app token or OAuth |
| **Proton Drive** | `protondrive` | `proton:vps-backups` | `rclone:proton:vps-backups/restic` | End-to-end encrypted storage |
| **pCloud** | `pcloud` | `pcloud:vps-backups` | `rclone:pcloud:vps-backups/restic` | Popular lifetime-plan option |
| **MEGA** | `mega` | `mega:vps-backups` | `rclone:mega:vps-backups/restic` | Built-in zero-knowledge encryption |
| **Koofr** | `koofr` | `koofr:vps-backups` | `rclone:koofr:vps-backups/restic` | EU-hosted privacy-friendly drive |
| **Box** | `box` | `box:vps-backups` | `rclone:box:vps-backups/restic` | Common in business/enterprise setups |
| **Nextcloud / ownCloud** | `webdav` | `nextcloud:vps-backups` | `rclone:nextcloud:vps-backups/restic` | Fully self-hosted private cloud drive |

> **Tip:** Object-storage providers (S3, B2, R2, Wasabi, Spaces, MinIO) don't return total "account free space" via `rclone about` — that's expected. Used bytes, object counts, safety cap tracking, snapshot history, and safe **Stage Restore** all work identically.

---

## Quick Setup (Any Provider)

### 1. Configure `rclone` as `root`
Keep credentials strictly owned by `root` so the unprivileged Nexus Patrol web server can **never** read them:

```bash
sudo rclone config
# Follow the prompts for your chosen provider (e.g. b2, r2, s3, hetzner, onedrive, gdrive)
sudo chmod 600 /root/.config/rclone/rclone.conf
sudo rclone lsd <remote_name>:
```

### 2. Update `config.json` and Sync Root Config
```json
"backup": {
  "local_repo": "/var/backups/restic",
  "remote_repo": "rclone:b2:my-vps-bucket/restic",
  "remote_root": "b2:my-vps-bucket",
  "remote_cap_gib": 500
}
```

Re-run `install.sh` so the root-owned copy at `/etc/vps-dashboard/config.json` stays in sync:

```bash
sudo bash install.sh
```

### 3. Initialize & Test the Off-Site Restic Repository
*(Make sure `/root/.config/restic/password` exists from Step 5 of [INSTALL_GUIDE.md](INSTALL_GUIDE.md).)*

```bash
# Replace rclone:b2:my-vps-bucket/restic with your backup.remote_repo
sudo RCLONE_CONFIG=/root/.config/rclone/rclone.conf \
     RESTIC_PASSWORD_FILE=/root/.config/restic/password \
     restic -r rclone:b2:my-vps-bucket/restic init

# Trigger first off-site upload & force a collector refresh
sudo /usr/local/sbin/vps-backup-mode remote
sudo /usr/bin/python3 /usr/local/sbin/vps-dashboard-collect --force-remote
```

Open **Cloud Vault** in Nexus Patrol to verify snapshot count, used bytes vs. cap, object count, and **Stage Restore**.

---

## Detailed Example: Google Drive (Private OAuth `client_id`)

If you use Google Drive, create your own Google Cloud Desktop OAuth `client_id` so you don't share `rclone`'s global rate limit (Nexus Patrol shows a green **Dedicated OAuth** badge when detected).

1. Open **https://console.cloud.google.com/** and create a project (e.g. `my-vps-backups`).
2. Go to **APIs & Services → Library**, enable **Google Drive API**.
3. Go to **APIs & Services → OAuth consent screen**:
   * User Type: **External** (or Internal for Google Workspace)
   * Add your Google email under **Test users** (or click **Publish App** so tokens don't expire every 7 days).
4. Go to **APIs & Services → Credentials → Create Credentials → OAuth client ID**:
   * Application type: **Desktop app**
   * Copy the **Client ID** and **Client Secret**.
5. Run `sudo rclone config`:
   * Name: **`gdrive`**, Storage: **`drive`**
   * Paste your `client_id` and `client_secret`
   * Scope: `1` (full Drive) or `3` (`drive.file` for least privilege)
   * **Auto config:** `n` → run the printed `rclone authorize "drive" ...` command on your local laptop browser and paste the token JSON back into the VPS.
6. Set `chmod 600 /root/.config/rclone/rclone.conf` and verify with `sudo rclone about gdrive:`.

*(For non-Google providers, Nexus Patrol automatically skips the Google OAuth notice.)*

---

## Automated Backups + Retention (Backup Policy cards)

`sudo bash install.sh` installs `/usr/local/sbin/vps-backup.sh` (reads your `config.json` repos, paths and quota cap) and a root-owned helper that writes the schedule.

Open **Local Vault** or **Cloud Vault** in Nexus Patrol and use the **Backup Policy** card on each tab to set, **independently per vault**:

| Setting | Options | Typical use |
|---|---|---|
| Frequency | once / twice / 4x / 6x per day | Local: frequent (every 6h). Cloud: once a day |
| First run | any time (server time) | Offset Cloud by ~15 min from Local if schedules differ |
| Retention | hourly / daily / weekly / monthly counts | Local: short and dense. Cloud: longer history |

Click **Use Recommended** to pre-fill a sensible preset, then **Save Policy**. The helper validates every value and writes `/etc/vps-backup/policy.conf` plus `/etc/cron.d/vps-backup`:

* Same schedule for both vaults: one `vps-backup.sh all` line (Local first, then off-site).
* Different schedules: separate `vps-backup.sh local` and `vps-backup.sh remote` lines.
* Retention is applied by `restic forget --prune` every **Sunday**, so snapshot counts can temporarily exceed your limits until then.
* A restic "exit 3" (snapshot saved, but a live file such as a SQLite `-wal` vanished mid-scan) is logged as a warning and never cancels the off-site upload.

Prefer managing cron by hand? Skip the cards and write your own `/etc/cron.d/vps-backup`:

```bash
echo '0 3 * * * root /usr/local/sbin/vps-backup.sh all' | sudo tee /etc/cron.d/vps-backup
```

Optional weekly 5% integrity check of your off-site repo: `restic -r <your-remote-repo> check --read-data-subset=5%`.

---

## Test Safe Recovery & Bare-Metal Rebuild

1. Open **Cloud Vault** in Nexus Patrol and click **Stage Restore** on any snapshot.
2. Enter an include path filter like `/etc/nginx`.
3. Inspect the extracted files under `/var/backups/restore-staging/` — **live files are never overwritten**.

### Full Bare-Metal Rebuild on a New VPS
1. Provision a fresh Ubuntu/Debian VPS and install `restic` + `rclone`.
2. Restore `/root/.config/rclone/rclone.conf` and `/root/.config/restic/password` from your offline password manager.
3. Run:
   ```bash
   sudo RCLONE_CONFIG=/root/.config/rclone/rclone.conf \
        RESTIC_PASSWORD_FILE=/root/.config/restic/password \
        restic -r <your-remote-repo> snapshots
   ```
4. Extract needed folders into `/var/backups/restore-staging`, inspect configs, and bring services back online.
