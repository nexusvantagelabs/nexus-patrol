#!/usr/bin/env bash
# Scheduled backup runner for Nexus Patrol (local restic + off-site rclone/restic).
# Usage: vps-backup.sh [all|local|remote]   (default: all; "gdrive" is accepted as an alias of "remote")
#
# Repos, paths, excludes and the off-site quota cap come from /etc/vps-dashboard/config.json ("backup" block).
# Schedule & retention come from /etc/vps-backup/policy.conf, written only by the root helper
# /usr/local/sbin/vps-backup-policy (dashboard "Backup Policy" cards).
set -euo pipefail

TARGET="${1:-all}"
[ "$TARGET" = "gdrive" ] && TARGET="remote"
if [[ "$TARGET" != "all" && "$TARGET" != "local" && "$TARGET" != "remote" ]]; then
  echo "Usage: $0 [all|local|remote]" >&2
  exit 2
fi

export RCLONE_CONFIG="${RCLONE_CONFIG:-/root/.config/rclone/rclone.conf}"
export RESTIC_PASSWORD_FILE="${RESTIC_PASSWORD_FILE:-/root/.config/restic/password}"

LOCAL_REPO="/var/backups/restic"
REMOTE_REPO="rclone:gdrive:restic"
REMOTE_ROOT="gdrive:"
EXCLUDES="/etc/restic/excludes.txt"
LOG_FILE="/var/log/vps-backup.log"
LOCK_FILE="/run/vps-backup.lock"
CAP_GIB=900
CFG_FILE="/etc/vps-dashboard/config.json"
POLICY_FILE="/etc/vps-backup/policy.conf"

CANDIDATE_PATHS=(
  /home
  /opt
  /var/www
  /usr/local
  /etc
  /root
  /var/lib/docker/volumes
)

if [ -f "$CFG_FILE" ]; then
  eval "$(python3 - "$CFG_FILE" <<'PY'
import json, shlex, sys
try:
    b = (json.load(open(sys.argv[1], encoding="utf-8")).get("backup") or {})
    if b.get("local_repo"): print(f"LOCAL_REPO={shlex.quote(str(b['local_repo']))}")
    if b.get("remote_repo"): print(f"REMOTE_REPO={shlex.quote(str(b['remote_repo']))}")
    if b.get("remote_root"):
        rr = str(b["remote_root"]).strip()
        if rr and ":" not in rr: rr += ":"
        print(f"REMOTE_ROOT={shlex.quote(rr)}")
    if b.get("excludes_file"): print(f"EXCLUDES={shlex.quote(str(b['excludes_file']))}")
    if b.get("remote_cap_gib"): print(f"CAP_GIB={int(b['remote_cap_gib'])}")
    paths = [str(p) for p in (b.get("paths") or []) if str(p).startswith("/")]
    if paths:
        print("CANDIDATE_PATHS=(" + " ".join(shlex.quote(p) for p in paths) + ")")
except Exception:
    pass
PY
  )"
fi

MAX_REMOTE_BYTES=$((CAP_GIB * 1024 * 1024 * 1024))

# Per-vault retention defaults (overridden by the policy file when present and valid)
LOCAL_KEEP_HOURLY=0;  LOCAL_KEEP_DAILY=7;  LOCAL_KEEP_WEEKLY=4;  LOCAL_KEEP_MONTHLY=6
GDRIVE_KEEP_HOURLY=0; GDRIVE_KEEP_DAILY=7; GDRIVE_KEEP_WEEKLY=4; GDRIVE_KEEP_MONTHLY=6

if [ -r "$POLICY_FILE" ]; then
  while IFS='=' read -r key val; do
    val="${val//$'\r'/}"
    case "$key" in
      KEEP_HOURLY|KEEP_DAILY|KEEP_WEEKLY|KEEP_MONTHLY)
        if [[ "$val" =~ ^[0-9]{1,3}$ ]]; then
          printf -v "LOCAL_${key}" '%s' "$val"
          printf -v "GDRIVE_${key}" '%s' "$val"
        fi
        ;;
      LOCAL_KEEP_HOURLY|LOCAL_KEEP_DAILY|LOCAL_KEEP_WEEKLY|LOCAL_KEEP_MONTHLY|\
      GDRIVE_KEEP_HOURLY|GDRIVE_KEEP_DAILY|GDRIVE_KEEP_WEEKLY|GDRIVE_KEEP_MONTHLY)
        if [[ "$val" =~ ^[0-9]{1,3}$ ]]; then
          printf -v "$key" '%s' "$val"
        fi
        ;;
    esac
  done < "$POLICY_FILE"
fi

BACKUP_PATHS=()
for p in "${CANDIDATE_PATHS[@]}"; do
  [ -e "$p" ] && BACKUP_PATHS+=("$p")
done

log() {
  echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" | tee -a "$LOG_FILE"
}

# restic exits 3 when the snapshot WAS saved but some files vanished/unreadable mid-scan
# (live SQLite -wal/-shm files, temp files). That is a warning, not a failure.
run_restic_backup() {
  local repo="$1" label="$2" rc=0
  $RUN_NICE restic -r "$repo" backup \
    --exclude-file="$EXCLUDES" \
    --one-file-system \
    --tag auto \
    "${BACKUP_PATHS[@]}" >> "$LOG_FILE" 2>&1 || rc=$?
  if [ "$rc" -eq 0 ]; then
    return 0
  elif [ "$rc" -eq 3 ]; then
    log "WARNING: $label snapshot saved, but some files vanished/unreadable during scan (restic exit 3). Continuing."
    return 0
  fi
  log "ERROR: $label backup failed (restic exit $rc)."
  return "$rc"
}

prune_repo() {
  local repo="$1" label="$2" kh="$3" kd="$4" kw="$5" km="$6"
  log "Running weekly retention prune for $label (${kh} hourly / ${kd} daily / ${kw} weekly / ${km} monthly)..."
  local args=(--keep-daily "$kd" --keep-weekly "$kw" --keep-monthly "$km" --prune)
  if [ "$kh" -gt 0 ]; then args=(--keep-hourly "$kh" "${args[@]}"); fi
  $RUN_NICE restic -r "$repo" forget "${args[@]}" >> "$LOG_FILE" 2>&1 || true
  log "$label weekly prune finished."
}

# Prevent overlapping runs
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  log "SKIP: Another backup is already running (target=$TARGET)."
  exit 0
fi

RUN_NICE="nice -n 19 ionice -c 3"

log "=== Starting VPS backup (target=$TARGET) ==="

# Failures in one target must not silently cancel the other target.
OVERALL_RC=0

if [[ "$TARGET" == "all" || "$TARGET" == "local" ]]; then
  log "Running LOCAL backup -> $LOCAL_REPO"
  if run_restic_backup "$LOCAL_REPO" "LOCAL"; then
    log "LOCAL backup finished."
  else
    OVERALL_RC=1
  fi
fi

if [[ "$TARGET" == "all" || "$TARGET" == "remote" ]]; then
  REMOTE_BYTES=$(rclone size "$REMOTE_ROOT" --json 2>/dev/null | python3 -c 'import sys,json; print(json.load(sys.stdin).get("bytes", 0))' || echo 0)
  REMOTE_GIB=$(awk "BEGIN {printf \"%.1f\", $REMOTE_BYTES/1024/1024/1024}")
  log "Current off-site backup size ($REMOTE_ROOT): ${REMOTE_GIB} GiB (cap: ${CAP_GIB}.0 GiB)"
  if [ "$REMOTE_BYTES" -ge "$MAX_REMOTE_BYTES" ]; then
    log "WARNING: Off-site backup reached >= ${CAP_GIB} GiB cap. Skipping upload!"
  else
    log "Running OFF-SITE backup -> $REMOTE_REPO"
    if run_restic_backup "$REMOTE_REPO" "OFF-SITE"; then
      log "OFF-SITE backup finished."
    else
      OVERALL_RC=1
    fi
  fi
fi

# Weekly retention cleanup on Sundays (day 7)
if [ "$(date +%u)" -eq 7 ]; then
  if [[ "$TARGET" == "all" || "$TARGET" == "local" ]]; then
    prune_repo "$LOCAL_REPO" "LOCAL" "$LOCAL_KEEP_HOURLY" "$LOCAL_KEEP_DAILY" "$LOCAL_KEEP_WEEKLY" "$LOCAL_KEEP_MONTHLY"
  fi
  if [[ "$TARGET" == "all" || "$TARGET" == "remote" ]]; then
    prune_repo "$REMOTE_REPO" "OFF-SITE" "$GDRIVE_KEEP_HOURLY" "$GDRIVE_KEEP_DAILY" "$GDRIVE_KEEP_WEEKLY" "$GDRIVE_KEEP_MONTHLY"
  fi
fi

if [ "$OVERALL_RC" -ne 0 ]; then
  log "=== VPS backup completed WITH ERRORS (target=$TARGET) ==="
  exit "$OVERALL_RC"
fi
log "=== VPS backup completed (target=$TARGET) ==="
