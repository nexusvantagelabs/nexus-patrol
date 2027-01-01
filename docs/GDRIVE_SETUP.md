# Off-Site Google Drive Backup Setup (`rclone` + `restic`)

This guide configures an **independent, client-side encrypted, provider-agnostic off-site backup vault** on Google Drive using your **own private Google Cloud OAuth `client_id`** (recommended for reliable speeds and dedicated API rate limits).

> **Important:** Back up your `/root/.config/restic/password` and `/root/.config/rclone/rclone.conf` into an **offline password manager**. If your VPS is completely lost, those two files are all you need to rebuild on a brand-new provider.

---

## Step 1 — Create Your Private Google Cloud OAuth Credentials

Using your own `client_id` avoids sharing `rclone`'s global quota with thousands of other users (and Nexus Patrol shows a **Dedicated OAuth** green badge when detected).

1. Open **https://console.cloud.google.com/** and create a new project (e.g. `my-vps-backups`).
2. Go to **APIs & Services → Library**, search for **Google Drive API**, and click **Enable**.
3. Go to **APIs & Services → OAuth consent screen**:
   * User Type: **External** (or Internal if using Google Workspace)
   * Fill in app name + your email
   * Add your Google account email under **Test users** (or click **Publish App** so refresh tokens don't expire every 7 days in Testing mode!)
4. Go to **APIs & Services → Credentials → Create Credentials → OAuth client ID**:
   * Application type: **Desktop app**
   * Name: `rclone-vps-backup`
5. Copy the generated **Client ID** and **Client Secret**.

---

## Step 2 — Configure `rclone` as Root

Run as `root` (so the unprivileged web server can **never** read your OAuth credentials):

```bash
sudo rclone config
```

Follow the prompts:
* `n` → New remote
* Name: **`gdrive`** *(must match `remote_root` in `config.json`)*
* Storage: **`drive`** (Google Drive)
* `client_id`: paste your **Client ID** from Step 1
* `client_secret`: paste your **Client Secret** from Step 1
* `scope`: **`1`** (Full access to files) — or `3` (`drive.file`) to restrict access strictly to files created by `rclone`
* Leave `service_account_file` blank
* Edit advanced config: `n`
* **Auto config:** **`n`** (since this is a headless VPS!)
  * On your **local laptop** (with a browser and `rclone` installed), run the `rclone authorize "drive" ...` command printed by the VPS.
  * Paste the resulting JSON token back into the VPS terminal.
* Configure as Shared Drive? `n` (unless using a Workspace Shared Drive)
* Confirm `y`, then `q` to quit.

Lock down permissions and verify:

```bash
sudo chmod 600 /root/.config/rclone/rclone.conf
sudo rclone about gdrive:
```

---

## Step 3 — Initialize the Off-Site Restic Repository

*(Make sure `/root/.config/restic/password` already exists from Step 5 of [INSTALL_GUIDE.md](INSTALL_GUIDE.md).)*

```bash
sudo RCLONE_CONFIG=/root/.config/rclone/rclone.conf \
     RESTIC_PASSWORD_FILE=/root/.config/restic/password \
     restic -r rclone:gdrive:restic init
```

Run a quick test backup and verify it shows up:

```bash
sudo /usr/local/sbin/vps-backup-mode gdrive
sudo /usr/bin/python3 /usr/local/sbin/vps-dashboard-collect --force-remote
```

Open **Google Drive Vault** in Nexus Patrol — you should now see:
* **Dedicated OAuth** green badge
* Live used space vs. your `900 GiB` safety cap
* Snapshot list with **Stage Restore** buttons

---

## Step 4 — Schedule Automated Daily Backups + Retention Pruning

Create `/etc/cron.d/vps-backup` to run daily at `03:00` (local + off-site, with `flock` locking and low CPU/disk priority):

```bash
sudo tee /etc/cron.d/vps-backup >/dev/null <<'EOF'
# Daily 03:00 local + off-site Restic backups
0 3 * * * root /usr/local/sbin/vps-backup-mode local && /usr/local/sbin/vps-backup-mode gdrive

# Weekly Sunday 05:00 retention prune (7 daily, 4 weekly, 6 monthly) + 5% integrity check
0 5 * * 0 root RCLONE_CONFIG=/root/.config/rclone/rclone.conf RESTIC_PASSWORD_FILE=/root/.config/restic/password sh -c 'restic -r /var/backups/restic forget --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune && restic -r rclone:gdrive:restic forget --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune && restic -r rclone:gdrive:restic check --read-data-subset=5%' >> /var/log/vps-backup.log 2>&1
EOF
```

---

## Step 5 — Test Disaster Recovery (Before You Ever Need It!)

1. In Nexus Patrol, open **Google Drive Vault** and click **Stage Restore** on any snapshot.
2. Enter a harmless include path filter like `/etc/nginx`.
3. Verify the extracted files appear under `/var/backups/restore-staging/` — **live files are never touched**.

### Full Bare-Metal Rebuild on a Brand-New VPS
If your original server or VPS provider disappears completely:
1. Provision a fresh Ubuntu VPS and install `restic` + `rclone`.
2. Restore `/root/.config/rclone/rclone.conf` and `/root/.config/restic/password` from your offline password manager.
3. List snapshots and extract to staging:
   ```bash
   sudo RCLONE_CONFIG=/root/.config/rclone/rclone.conf \
        RESTIC_PASSWORD_FILE=/root/.config/restic/password \
        restic -r rclone:gdrive:restic snapshots
   ```
4. Restore needed folders (`--target /var/backups/restore-staging`), verify configs, and bring services back up.

---

## Using Other Cloud Providers (70+ Supported via `rclone`)

You do **not** have to use Google Drive! **Nexus Patrol reads `backup.remote_repo` and `backup.remote_root` from `/etc/vps-dashboard/config.json`** (synced automatically from your `config.json` whenever you run `sudo bash install.sh`).

For non-Google backends, Nexus Patrol automatically skips the Google-specific `client_id` OAuth warning and tracks repository size, object count, quota cap, snapshots, and safe staged restores identically.

| Cloud Provider | `rclone` Type | Example `remote_root` | Example `remote_repo` |
| :--- | :--- | :--- | :--- |
| **Google Drive** | `drive` | `gdrive:` | `rclone:gdrive:restic` |
| **Backblaze B2** | `b2` | `b2:my-vps-bucket` | `rclone:b2:my-vps-bucket/restic` |
| **Cloudflare R2** | `s3` (Cloudflare) | `r2:my-vps-bucket` | `rclone:r2:my-vps-bucket/restic` |
| **AWS S3 / Wasabi / MinIO** | `s3` | `s3:my-vps-bucket` | `rclone:s3:my-vps-bucket/restic` |
| **Hetzner Storage Box** | `sftp` | `hetzner:backups` | `rclone:hetzner:backups/restic` |
| **Microsoft OneDrive** | `onedrive` | `onedrive:vps-backups` | `rclone:onedrive:vps-backups/restic` |
| **Dropbox** | `dropbox` | `dropbox:vps-backups` | `rclone:dropbox:vps-backups/restic` |

### Quick Switch Example (e.g. Backblaze B2)

1. Run `sudo rclone config` and create your remote (e.g. `b2`).
2. Update `config.json`:
   ```json
   "backup": {
     "local_repo": "/var/backups/restic",
     "remote_repo": "rclone:b2:my-vps-bucket/restic",
     "remote_root": "b2:my-vps-bucket",
     "remote_cap_gib": 500
   }
   ```
3. Re-sync the root-owned config and initialize:
   ```bash
   sudo bash install.sh
   sudo RCLONE_CONFIG=/root/.config/rclone/rclone.conf \
        RESTIC_PASSWORD_FILE=/root/.config/restic/password \
        restic -r rclone:b2:my-vps-bucket/restic init
   sudo /usr/bin/python3 /usr/local/sbin/vps-dashboard-collect --force-remote
   ```

> **Note:** Object-storage providers like S3, B2, and R2 do not report total "account free space" via `rclone about` — that's normal. Used bytes, object counts, safety cap tracking, snapshots, and **Stage Restore** all work fully.
