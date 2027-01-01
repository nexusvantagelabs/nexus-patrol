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

## Using S3, Backblaze B2, Wasabi, or Hetzner Storage Box Instead?

`rclone` supports 70+ cloud storage providers. Simply configure your preferred remote in `sudo rclone config` (e.g. `b2:` or `s3:`) and update `backup.remote_repo` and `backup.remote_root` in `config.json`.
