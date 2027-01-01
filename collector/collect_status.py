#!/usr/bin/env python3
"""Root-run read-only status collector for Nexus VPS Dashboard.

Collects strictly non-secret operational metadata into /var/lib/vps-dashboard/status.json
so the unprivileged FastAPI dashboard can display root-owned restic backups, Google Drive
status, backup logs, SSL cert expiry, and all system/user crontabs safely.
"""

from __future__ import annotations

import argparse
import configparser
import fcntl
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

# Load cron_utils from root-owned lib directory (never from a user-writable path when running as root).
ROOT_LIB_DIR = Path("/usr/local/lib/vps-dashboard")
if ROOT_LIB_DIR.exists():
    sys.path.insert(0, str(ROOT_LIB_DIR))
elif os.geteuid() != 0:
    REPO_APP_DIR = Path(__file__).resolve().parent.parent / "app"
    if REPO_APP_DIR.exists():
        sys.path.insert(0, str(REPO_APP_DIR))

try:
    from cron_utils import compute_next_run, describe_schedule  # type: ignore
except ImportError:
    def compute_next_run(schedule: str, now: datetime | None = None) -> str | None:
        return None

    def describe_schedule(schedule: str) -> str:
        return schedule


OUTPUT_PATH = Path("/var/lib/vps-dashboard/status.json")
BACKUP_SCRIPT = Path("/usr/local/sbin/vps-backup.sh")
BACKUP_LOG = Path("/var/log/vps-backup.log")
BACKUP_LOCK = Path("/run/vps-backup.lock")
RESTORE_LOG = Path("/var/log/vps-restore.log")
RESTORE_LOCK = Path("/run/vps-restore.lock")
RESTORE_STAGING = Path("/var/backups/restore-staging")
UPDATE_LOG = Path("/var/log/vps-update.log")
UPDATE_LOCK = Path("/run/vps-system-update.lock")
SSH_DB_PATH = Path("/var/lib/vps-dashboard/ssh_events.db")
EXCLUDES_FILE = Path("/etc/restic/excludes.txt")
RESTIC_PASSWORD_FILE = Path("/root/.config/restic/password")
RCLONE_CONFIG = Path("/root/.config/rclone/rclone.conf")
LOCAL_RESTIC_REPO = Path("/var/backups/restic")
GDRIVE_RESTIC_REPO = "rclone:gdrive:restic"
GDRIVE_REMOTE_ROOT = "gdrive:"
DEFAULT_GDRIVE_CAP_BYTES = 900 * 1024 * 1024 * 1024
REMOTE_CACHE_TTL_SECONDS = 1800  # 30 minutes to avoid rate-limiting Google Drive API
ADVISORY_CACHE_TTL_SECONDS = 6 * 3600  # 6 hours for CISA KEV + Ubuntu USN feeds

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UBUNTU_USN_RSS = "https://ubuntu.com/security/notices/rss.xml"
STACK_CVE_RE = re.compile(
    r"\b(php|openssl|nginx|openssh|linux|kernel|docker|postgres|postgresql|redis|ubuntu|chrome|chromium|postfix|dovecot|roundcube|sogo|python|node\.js|curl|sudo|systemd|gnupg|glibc|envoy)\b",
    re.I,
)
CRITICAL_PKG_RE = re.compile(
    r"^(php|nginx|openssl|libssl|openssh|docker|containerd|crowdsec|linux-image|linux-headers|sudo|systemd|gnupg|gpg|curl|libcurl|libnftables|postgresql|redis|google-chrome|libc6|fail2ban)",
    re.I,
)
WEB_PROBE_RE = re.compile(
    r"(\.env|\.git|wp-login|wp-admin|wp-content|xmlrpc|phpunit|eval-stdin|cgi-bin|phpinfo|adminer|phpmyadmin|boaform|HNAP1|config\.php|shell\.php|cmd=|/etc/passwd|\.\./)",
    re.I,
)

REDACT_PATTERNS = [
    re.compile(r"(?i)(password|passwd|passphrase|secret|token|api[_-]?key|client_secret|refresh_token|access_token)\s*[:=]\s*\S+"),
    re.compile(r"(?i)(authorization:\s*bearer\s+)\S+"),
]


def redact_line(line: str) -> str:
    out = line
    for pat in REDACT_PATTERNS:
        out = pat.sub(lambda m: m.group(1) + "[REDACTED]" if m.lastindex else "[REDACTED]", out)
    return out


def run_cmd(cmd: list[str], env: dict[str, str] | None = None, timeout: int = 30) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"Timed out after {timeout}s"
    except Exception as exc:
        return 1, "", str(exc)


def _load_backup_json_config() -> dict:
    """Read root-owned /etc/vps-dashboard/config.json (never unprivileged user files)."""
    for path in (Path("/etc/vps-dashboard/config.json"),):
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data.get("backup") or {}
            except Exception:
                pass
    return {}


def parse_backup_config() -> dict:
    bcfg = _load_backup_json_config()
    remote_repo = str(bcfg.get("remote_repo") or GDRIVE_RESTIC_REPO).strip()
    remote_root = str(bcfg.get("remote_root") or GDRIVE_REMOTE_ROOT).strip()
    if remote_root and ":" not in remote_root:
        remote_root = f"{remote_root}:"
    local_repo = str(bcfg.get("local_repo") or LOCAL_RESTIC_REPO).strip()
    excludes_file = str(bcfg.get("excludes_file") or EXCLUDES_FILE).strip()
    cap_gib = bcfg.get("remote_cap_gib")
    cap_bytes = int(cap_gib) * 1024 * 1024 * 1024 if cap_gib else DEFAULT_GDRIVE_CAP_BYTES

    cfg = {
        "script_path": str(BACKUP_SCRIPT),
        "script_exists": BACKUP_SCRIPT.exists(),
        "local_repo": local_repo,
        "gdrive_repo": remote_repo,
        "remote_root": remote_root,
        "gdrive_cap_bytes": cap_bytes,
        "excludes_file": excludes_file,
        "log_file": str(BACKUP_LOG),
        "candidate_paths": [
            {"path": str(p), "exists": Path(str(p)).exists()}
            for p in (bcfg.get("paths") or [])
            if str(p).startswith("/")
        ],
        "excludes": [],
        "schedule": "0 3 * * *",
        "schedule_human": "Daily at 03:00",
        "retention": "7 daily / 4 weekly / 6 monthly (pruned Sundays)",
    }

    if BACKUP_SCRIPT.exists():
        try:
            text = BACKUP_SCRIPT.read_text(encoding="utf-8", errors="replace")
            m_cap = re.search(r"MAX_GDRIVE_BYTES=\$\(\((\d+)\s*\*\s*1024\s*\*\s*1024\s*\*\s*1024\)\)", text)
            if m_cap and not cap_gib:
                cfg["gdrive_cap_bytes"] = int(m_cap.group(1)) * 1024 * 1024 * 1024
            m_local = re.search(r'^LOCAL_REPO="([^"]+)"', text, re.M)
            if m_local and not bcfg.get("local_repo"):
                cfg["local_repo"] = m_local.group(1)
            m_gdrive = re.search(r'^GDRIVE_REPO="([^"]+)"', text, re.M)
            if m_gdrive and not bcfg.get("remote_repo"):
                cfg["gdrive_repo"] = m_gdrive.group(1)
            m_paths = re.search(r"CANDIDATE_PATHS=\((.*?)\)", text, re.S)
            if m_paths and not cfg["candidate_paths"]:
                paths = [line.strip() for line in m_paths.group(1).splitlines() if line.strip().startswith("/")]
                cfg["candidate_paths"] = [
                    {"path": p, "exists": Path(p).exists()} for p in paths
                ]
        except Exception:
            pass

    exc_path = Path(excludes_file)
    if exc_path.exists():
        try:
            lines = exc_path.read_text(encoding="utf-8", errors="replace").splitlines()
            cfg["excludes"] = [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]
        except Exception:
            pass

    cron_file = Path("/etc/cron.d/vps-backup")
    if cron_file.exists():
        try:
            for ln in cron_file.read_text(encoding="utf-8", errors="replace").splitlines():
                ln = ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                parts = ln.split()
                if len(parts) >= 7:
                    sched = " ".join(parts[:5])
                    cfg["schedule"] = sched
                    cfg["schedule_human"] = describe_schedule(sched)
                    break
        except Exception:
            pass

    pol = Path("/etc/vps-backup/policy.conf")
    if pol.exists():
        try:
            kv = {}
            for ln in pol.read_text(encoding="utf-8").splitlines():
                if "=" in ln and not ln.lstrip().startswith("#"):
                    k, v = ln.split("=", 1)
                    kv[k.strip()] = v.strip()

            def _fmt_ret(prefix: str) -> str:
                kh = int(kv.get(f"{prefix}_KEEP_HOURLY", kv.get("KEEP_HOURLY", 0)) or 0)
                kd = int(kv.get(f"{prefix}_KEEP_DAILY", kv.get("KEEP_DAILY", 7)) or 7)
                kw = int(kv.get(f"{prefix}_KEEP_WEEKLY", kv.get("KEEP_WEEKLY", 4)) or 4)
                km = int(kv.get(f"{prefix}_KEEP_MONTHLY", kv.get("KEEP_MONTHLY", 6)) or 6)
                parts = []
                if kh > 0:
                    parts.append(f"{kh}h")
                parts.append(f"{kd}d")
                if kw > 0:
                    parts.append(f"{kw}w")
                if km > 0:
                    parts.append(f"{km}m")
                return " / ".join(parts)

            loc_r = _fmt_ret("LOCAL")
            gd_r = _fmt_ret("GDRIVE")
            cfg["retention_local"] = loc_r
            cfg["retention_gdrive"] = gd_r
            cfg["retention"] = f"{loc_r} (pruned Sun)" if loc_r == gd_r else f"Local {loc_r} · Cloud {gd_r} (Sun)"
        except Exception:
            pass

    cfg["next_run"] = compute_next_run(cfg["schedule"])
    return cfg


def check_backup_running() -> bool:
    if not BACKUP_LOCK.exists():
        return False
    try:
        with BACKUP_LOCK.open("r+") as fh:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                return False
            except BlockingIOError:
                return True
    except PermissionError:
        return False
    except Exception:
        return False


def dir_size_bytes(path: Path) -> int:
    rc, out, _ = run_cmd(["du", "-sb", str(path)], timeout=20)
    if rc == 0 and out.strip():
        try:
            return int(out.split()[0])
        except ValueError:
            return 0
    return 0


def format_snapshots(raw_list: list[dict]) -> list[dict]:
    items = []
    for snap in raw_list:
        summary = snap.get("summary") or {}
        items.append({
            "id": snap.get("short_id") or (snap.get("id", "")[:8]),
            "full_id": snap.get("id", ""),
            "time": snap.get("time"),
            "hostname": snap.get("hostname"),
            "username": snap.get("username"),
            "tags": snap.get("tags") or [],
            "paths": snap.get("paths") or [],
            "total_bytes_processed": summary.get("total_bytes_processed"),
            "total_files_processed": summary.get("total_files_processed"),
            "data_added": summary.get("data_added"),
        })
    items.sort(key=lambda x: x.get("time") or "", reverse=True)
    return items


def collect_local_restic(local_repo_str: str) -> dict:
    repo = Path(local_repo_str)
    result = {
        "repo": local_repo_str,
        "exists": repo.exists(),
        "initialized": (repo / "config").exists(),
        "size_bytes": 0,
        "lock_count": 0,
        "snapshot_count": 0,
        "latest_snapshot": None,
        "snapshots": [],
        "error": None,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
    if not repo.exists():
        result["error"] = f"Repository path not found: {local_repo_str}"
        return result

    result["size_bytes"] = dir_size_bytes(repo)
    locks_dir = repo / "locks"
    if locks_dir.exists():
        try:
            result["lock_count"] = sum(1 for p in locks_dir.iterdir() if p.is_file())
        except Exception:
            pass

    if not RESTIC_PASSWORD_FILE.exists():
        result["error"] = "Restic password file missing"
        return result

    env = os.environ.copy()
    env["RESTIC_PASSWORD_FILE"] = str(RESTIC_PASSWORD_FILE)
    rc, out, err = run_cmd(["restic", "-r", local_repo_str, "snapshots", "--json"], env=env, timeout=25)
    if rc == 0:
        try:
            snaps = format_snapshots(json.loads(out or "[]"))
            result["snapshots"] = snaps
            result["snapshot_count"] = len(snaps)
            result["latest_snapshot"] = snaps[0]["time"] if snaps else None
        except Exception as exc:
            result["error"] = f"Failed to parse snapshots JSON: {exc}"
    else:
        result["error"] = redact_line((err or out).strip())[:300]
    return result


def collect_gdrive_remote(gdrive_repo: str, cap_bytes: int, previous: dict | None, force_remote: bool, remote_root: str = GDRIVE_REMOTE_ROOT) -> dict:
    now_utc = datetime.now(timezone.utc)
    if not force_remote and previous and previous.get("checked_at"):
        try:
            prev_dt = datetime.fromisoformat(previous["checked_at"])
            age = (now_utc - prev_dt).total_seconds()
            if age < REMOTE_CACHE_TTL_SECONDS and not previous.get("error"):
                cached = dict(previous)
                cached["from_cache"] = True
                cached["cache_age_seconds"] = int(age)
                cached["cap_bytes"] = cap_bytes
                return cached
        except Exception:
            pass

    notices: list[str] = []
    result = {
        "repo": gdrive_repo,
        "remote_configured": RCLONE_CONFIG.exists(),
        "private_client_id": False,
        "used_bytes": None,
        "object_count": None,
        "quota_total_bytes": None,
        "quota_used_bytes": None,
        "quota_other_bytes": None,
        "quota_free_bytes": None,
        "quota_trashed_bytes": None,
        "cap_bytes": cap_bytes,
        "snapshot_count": 0,
        "latest_snapshot": None,
        "snapshots": [],
        "notices": notices,
        "error": None,
        "from_cache": False,
        "cache_age_seconds": 0,
        "checked_at": now_utc.isoformat(),
    }

    if not RCLONE_CONFIG.exists():
        result["error"] = "rclone config not found"
        return result

    # Strictly boolean check — never copy or expose client_id/client_secret values.
    # For non-Google Drive remotes (S3, B2, R2, SFTP, etc.), mark private_client_id=True so no GDrive OAuth warning triggers.
    remote_section = remote_root.split(":", 1)[0].strip() if ":" in remote_root else remote_root.strip()
    try:
        cp = configparser.ConfigParser()
        cp.read(RCLONE_CONFIG, encoding="utf-8")
        if remote_section and cp.has_section(remote_section):
            rtype = cp.get(remote_section, "type", fallback="").strip().lower()
            if rtype == "drive":
                result["private_client_id"] = bool(
                    cp.get(remote_section, "client_id", fallback="").strip()
                    and cp.get(remote_section, "client_secret", fallback="").strip()
                )
            else:
                result["private_client_id"] = True
    except Exception:
        pass

    env = os.environ.copy()
    env["RCLONE_CONFIG"] = str(RCLONE_CONFIG)

    seen_notice_bodies: set[str] = set()

    def harvest_notices(stderr_text: str) -> None:
        for ln in stderr_text.splitlines():
            clean = redact_line(ln.strip())
            if "NOTICE:" not in clean:
                continue
            body = clean.split("NOTICE:", 1)[1].strip()
            if body not in seen_notice_bodies:
                seen_notice_bodies.add(body)
                notices.append(body)

    # 1 & 2. Run remote quota (if supported by backend) & backup folder size concurrently
    with ThreadPoolExecutor(max_workers=2) as pool:
        fut_about = pool.submit(run_cmd, ["rclone", "about", remote_root, "--json"], env, 60)
        fut_size = pool.submit(run_cmd, ["rclone", "size", remote_root, "--json"], env, 60)
        rc_about, out_about, err_about = fut_about.result()
        rc_sz, out_sz, err_sz = fut_size.result()

    harvest_notices(err_about)
    harvest_notices(err_sz)

    if rc_about == 0 and out_about.strip():
        try:
            about = json.loads(out_about)
            result["quota_total_bytes"] = about.get("total")
            result["quota_used_bytes"] = about.get("used")
            result["quota_other_bytes"] = about.get("other")
            result["quota_free_bytes"] = about.get("free")
            result["quota_trashed_bytes"] = about.get("trashed")
        except Exception:
            pass

    if rc_sz == 0 and out_sz.strip():
        try:
            sz = json.loads(out_sz)
            result["used_bytes"] = sz.get("bytes", 0)
            result["object_count"] = sz.get("count", 0)
        except Exception as exc:
            result["error"] = f"rclone size parse failed: {exc}"
    elif previous and previous.get("used_bytes") is not None:
        # Preserve last known usage if transient timeout occurs
        result["used_bytes"] = previous.get("used_bytes")
        result["object_count"] = previous.get("object_count")
        notices.append("Showing previous cached folder size (live check timed out or failed).")
        if rc_sz != 0:
            result["error"] = redact_line(err_sz.strip())[:240] or "rclone size failed"
    else:
        result["error"] = redact_line(err_sz.strip())[:240] or "rclone size failed"

    # 3. Restic snapshots on Google Drive
    if RESTIC_PASSWORD_FILE.exists():
        env_r = env.copy()
        env_r["RESTIC_PASSWORD_FILE"] = str(RESTIC_PASSWORD_FILE)
        rc_sn, out_sn, err_sn = run_cmd(
            ["restic", "-r", gdrive_repo, "snapshots", "--json"], env=env_r, timeout=40
        )
        harvest_notices(err_sn)
        if rc_sn == 0:
            try:
                snaps = format_snapshots(json.loads(out_sn or "[]"))
                result["snapshots"] = snaps
                result["snapshot_count"] = len(snaps)
                result["latest_snapshot"] = snaps[0]["time"] if snaps else None
            except Exception as exc:
                result["error"] = f"GDrive snapshots parse failed: {exc}"
        elif not result["error"]:
            result["error"] = redact_line((err_sn or out_sn).strip())[:240]

    return result


def collect_backup_log() -> dict:
    is_running = check_backup_running()
    info = {
        "path": str(BACKUP_LOG),
        "exists": BACKUP_LOG.exists(),
        "size_bytes": 0,
        "updated_at": None,
        "running": is_running,
        "status": "running" if is_running else "pending_first_run",
        "last_started_at": None,
        "last_completed_at": None,
        "last_local_status": None,
        "last_gdrive_status": None,
        "last_gdrive_report": None,
        "lines": [],
    }
    if not BACKUP_LOG.exists():
        return info

    try:
        st = BACKUP_LOG.stat()
        info["size_bytes"] = st.st_size
        info["updated_at"] = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
        raw_lines = BACKUP_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
        tail = [redact_line(ln) for ln in raw_lines[-250:]]
        info["lines"] = tail

        ts_re = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]\s*(.*)$")
        warnings = 0
        errors = 0
        for ln in raw_lines[-600:]:
            m = ts_re.match(ln)
            msg = m.group(2) if m else ln
            ts = m.group(1) if m else None
            if "=== Starting VPS backup ===" in msg:
                info["last_started_at"] = ts
                warnings = 0
                errors = 0
            elif "LOCAL backup finished." in msg:
                info["last_local_status"] = {"status": "ok", "at": ts}
            elif "Current Google Drive backup folder size:" in msg:
                info["last_gdrive_report"] = msg
            elif "GOOGLE DRIVE backup finished." in msg:
                info["last_gdrive_status"] = {"status": "ok", "at": ts}
            elif "Skipping upload!" in msg or "WARNING:" in msg:
                warnings += 1
                if "Google Drive" in msg:
                    info["last_gdrive_status"] = {"status": "warning", "at": ts, "message": msg}
            elif "=== VPS backup completed ===" in msg:
                info["last_completed_at"] = ts
            elif re.search(r"\b(fatal|error:|failed)\b", msg, re.I):
                errors += 1

        if is_running:
            info["status"] = "running"
        elif info["last_completed_at"]:
            if errors > 0:
                info["status"] = "error"
            elif warnings > 0:
                info["status"] = "warning"
            else:
                info["status"] = "ok"
        elif errors > 0:
            info["status"] = "error"
        elif raw_lines:
            info["status"] = "warning"
    except Exception as exc:
        info["lines"] = [f"Failed to read log: {exc}"]
        info["status"] = "error"

    return info


def collect_restore_status() -> dict:
    is_running = False
    if RESTORE_LOCK.exists():
        try:
            with RESTORE_LOCK.open("r+") as fh:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except BlockingIOError:
                    is_running = True
        except Exception:
            pass

    staged: list[dict] = []
    if RESTORE_STAGING.exists() and RESTORE_STAGING.is_dir():
        try:
            entries = sorted(
                (p for p in RESTORE_STAGING.iterdir() if p.is_dir()),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            for p in entries[:20]:
                st = p.stat()
                staged.append({
                    "name": p.name,
                    "path": str(p),
                    "size_bytes": dir_size_bytes(p),
                    "created_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                })
        except Exception:
            pass

    lines: list[str] = []
    updated_at = None
    if RESTORE_LOG.exists():
        try:
            st = RESTORE_LOG.stat()
            updated_at = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
            raw = RESTORE_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
            lines = [redact_line(ln) for ln in raw[-120:]]
        except Exception as exc:
            lines = [f"Failed to read restore log: {exc}"]

    return {
        "running": is_running,
        "staging_dir": str(RESTORE_STAGING),
        "staged": staged,
        "log_exists": RESTORE_LOG.exists(),
        "log_updated_at": updated_at,
        "log_lines": lines,
    }


def collect_crons() -> list[dict]:
    now = datetime.now().astimezone()
    jobs: list[dict] = []

    def add_job(source: str, user: str, schedule: str, command: str, origin: str, extra: dict | None = None) -> None:
        item = {
            "id": f"{source}:{user}:{len(jobs)}",
            "source": source,
            "user": user,
            "schedule": schedule,
            "schedule_human": describe_schedule(schedule),
            "command": redact_line(command),
            "origin": origin,
            "next_run": compute_next_run(schedule, now=now),
            "enabled": True,
        }
        if extra:
            item.update(extra)
        jobs.append(item)

    def parse_system_cron_file(path: Path, source: str) -> None:
        try:
            for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
                ln = raw.strip()
                if not ln or ln.startswith("#"):
                    continue
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", ln):
                    continue
                if ln.startswith("@"):
                    parts = ln.split(None, 2)
                    if len(parts) == 3:
                        add_job(source, parts[1], parts[0], parts[2], str(path))
                else:
                    parts = ln.split(None, 6)
                    if len(parts) == 7:
                        add_job(source, parts[5], " ".join(parts[:5]), parts[6], str(path))
        except Exception:
            pass

    # /etc/crontab
    crontab_file = Path("/etc/crontab")
    if crontab_file.exists():
        parse_system_cron_file(crontab_file, "crontab")

    # /etc/cron.d/*
    cron_d = Path("/etc/cron.d")
    if cron_d.exists():
        for entry in sorted(cron_d.iterdir()):
            if entry.is_file() and not entry.name.startswith("."):
                parse_system_cron_file(entry, "cron.d")

    # Periodic directories
    periodic_map = {
        "cron.hourly": "17 * * * *",
        "cron.daily": "25 6 * * *",
        "cron.weekly": "47 6 * * 7",
        "cron.monthly": "52 6 1 * *",
    }
    for dirname, sched in periodic_map.items():
        dpath = Path("/etc") / dirname
        if not dpath.exists():
            continue
        for entry in sorted(dpath.iterdir()):
            if entry.name.startswith(".") or not (entry.is_file() or entry.is_symlink()):
                continue
            if not os.access(entry, os.X_OK):
                continue
            add_job("periodic", "root", sched, str(entry), str(dpath))

    # User crontabs
    spool = Path("/var/spool/cron/crontabs")
    if spool.exists():
        for entry in sorted(spool.iterdir()):
            if not entry.is_file():
                continue
            user = entry.name
            try:
                for raw in entry.read_text(encoding="utf-8", errors="replace").splitlines():
                    ln = raw.strip()
                    if not ln or ln.startswith("#"):
                        continue
                    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", ln):
                        continue
                    if ln.startswith("@"):
                        parts = ln.split(None, 1)
                        if len(parts) == 2:
                            add_job("user", user, parts[0], parts[1], f"crontab -u {user}")
                    else:
                        parts = ln.split(None, 5)
                        if len(parts) == 6:
                            add_job("user", user, " ".join(parts[:5]), parts[5], f"crontab -u {user}")
            except Exception:
                pass

    # Systemd timers
    rc, out, _ = run_cmd(["systemctl", "list-timers", "--all", "--no-pager", "--output=json"], timeout=10)
    if rc == 0 and out.strip():
        try:
            timers = json.loads(out)
            for t in timers:
                unit = t.get("unit") or ""
                activates = t.get("activates") or ""
                next_us = t.get("next")
                last_us = t.get("last")
                next_iso = None
                last_iso = None
                if isinstance(next_us, int) and next_us > 0:
                    next_iso = datetime.fromtimestamp(next_us / 1_000_000, tz=timezone.utc).astimezone().isoformat()
                if isinstance(last_us, int) and last_us > 0:
                    last_iso = datetime.fromtimestamp(last_us / 1_000_000, tz=timezone.utc).astimezone().isoformat()
                jobs.append({
                    "id": f"timer:{unit}",
                    "source": "systemd-timer",
                    "user": "systemd",
                    "schedule": unit,
                    "schedule_human": "Systemd timer",
                    "command": activates or unit,
                    "origin": f"systemd ({unit})",
                    "next_run": next_iso,
                    "last_run": last_iso,
                    "enabled": True,
                })
        except Exception:
            pass

    return jobs


def collect_security_threats() -> dict:
    """Collect past & current intrusion attempts from CrowdSec, Fail2Ban, SSH auth.log, and Nginx logs."""
    result: dict = {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "crowdsec": {
            "installed": shutil.which("cscli") is not None,
            "active_bans": [],
            "active_ban_count": 0,
            "recent_alerts": [],
            "alert_count": 0,
            "top_scenarios": [],
            "top_countries": [],
            "top_ips": [],
            "hourly_24h": [{"hour": h, "count": 0} for h in range(24)],
        },
        "fail2ban": {
            "installed": shutil.which("fail2ban-client") is not None,
            "jails": [],
            "total_currently_banned": 0,
            "total_banned_ever": 0,
        },
        "ssh_auth": {
            "failed_password_count": 0,
            "invalid_user_count": 0,
            "top_targeted_users": [],
            "top_failed_ips": [],
            "recent_accepted": [],
        },
        "web_probes": {
            "total_detected": 0,
            "top_paths": [],
            "top_ips": [],
            "recent": [],
        },
        "defense_controls": [],
    }

    # 1. CrowdSec active decisions
    if result["crowdsec"]["installed"]:
        rc_d, out_d, _ = run_cmd(["cscli", "decisions", "list", "-o", "json"], timeout=10)
        if rc_d == 0 and out_d.strip():
            try:
                raw_d = json.loads(out_d) or []
                bans = []
                for alert in raw_d:
                    meta_map = {}
                    for ev in (alert.get("events") or [])[:1]:
                        for m in ev.get("meta") or []:
                            meta_map[m.get("key", "")] = m.get("value", "")
                    for dec in alert.get("decisions") or []:
                        bans.append({
                            "id": dec.get("id"),
                            "ip": dec.get("value"),
                            "scenario": (dec.get("scenario") or "").replace("crowdsecurity/", ""),
                            "type": dec.get("type"),
                            "duration": dec.get("duration"),
                            "origin": dec.get("origin"),
                            "country": meta_map.get("IsoCode") or "—",
                            "asn_org": meta_map.get("ASNOrg") or "—",
                            "created_at": alert.get("created_at"),
                        })
                result["crowdsec"]["active_bans"] = bans[:60]
                result["crowdsec"]["active_ban_count"] = len(bans)
            except Exception:
                pass

        # CrowdSec recent alerts (past + current attempts)
        rc_a, out_a, _ = run_cmd(["cscli", "alerts", "list", "-l", "100", "-o", "json"], timeout=12)
        if rc_a == 0 and out_a.strip():
            try:
                raw_a = json.loads(out_a) or []
                scen_counter: Counter = Counter()
                country_counter: Counter = Counter()
                ip_counter: Counter = Counter()
                hourly_counts = [0] * 24
                now_utc = datetime.now(timezone.utc)
                recent_alerts = []
                for a in raw_a:
                    scen = (a.get("scenario") or "unknown").replace("crowdsecurity/", "")
                    src = a.get("source") or {}
                    ip = src.get("ip") or src.get("value") or "—"
                    country = src.get("cn") or "—"
                    asn_org = src.get("as_name") or "—"
                    if country == "—":
                        for ev in (a.get("events") or [])[:1]:
                            for m in ev.get("meta") or []:
                                if m.get("key") == "IsoCode":
                                    country = m.get("value") or "—"
                                elif m.get("key") == "ASNOrg" and asn_org == "—":
                                    asn_org = m.get("value") or "—"
                    scen_counter[scen] += 1
                    if country and country != "—":
                        country_counter[country] += 1
                    if ip and ip != "—":
                        ip_counter[ip] += 1
                    created = a.get("created_at") or ""
                    if created:
                        try:
                            dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                            if (now_utc - dt).total_seconds() <= 86400:
                                local_dt = dt.astimezone()
                                hourly_counts[local_dt.hour] += 1
                        except Exception:
                            pass
                    if len(recent_alerts) < 40:
                        recent_alerts.append({
                            "id": a.get("id"),
                            "created_at": created,
                            "ip": ip,
                            "country": country,
                            "asn_org": asn_org,
                            "scenario": scen,
                            "events_count": a.get("events_count") or 1,
                            "banned": bool(a.get("decisions")),
                        })
                result["crowdsec"]["recent_alerts"] = recent_alerts
                result["crowdsec"]["alert_count"] = len(raw_a)
                result["crowdsec"]["top_scenarios"] = [{"label": k, "count": v} for k, v in scen_counter.most_common(8)]
                result["crowdsec"]["top_countries"] = [{"label": k, "count": v} for k, v in country_counter.most_common(8)]
                result["crowdsec"]["top_ips"] = [{"ip": k, "count": v} for k, v in ip_counter.most_common(8)]
                result["crowdsec"]["hourly_24h"] = [{"hour": h, "count": hourly_counts[h]} for h in range(24)]
            except Exception:
                pass

    # 2. Fail2Ban jails
    if result["fail2ban"]["installed"]:
        rc_f, out_f, _ = run_cmd(["fail2ban-client", "status"], timeout=6)
        if rc_f == 0:
            m_j = re.search(r"Jail list:\s*(.+)", out_f)
            if m_j:
                jail_names = [j.strip() for j in m_j.group(1).split(",") if j.strip()]
                for jname in jail_names:
                    rc_j, out_j, _ = run_cmd(["fail2ban-client", "status", jname], timeout=5)
                    if rc_j != 0:
                        continue
                    def _extract(pat: str) -> int:
                        mm = re.search(pat, out_j)
                        return int(mm.group(1)) if mm else 0
                    cur_ban = _extract(r"Currently banned:\s*(\d+)")
                    tot_ban = _extract(r"Total banned:\s*(\d+)")
                    cur_fail = _extract(r"Currently failed:\s*(\d+)")
                    tot_fail = _extract(r"Total failed:\s*(\d+)")
                    result["fail2ban"]["jails"].append({
                        "name": jname,
                        "currently_failed": cur_fail,
                        "total_failed": tot_fail,
                        "currently_banned": cur_ban,
                        "total_banned": tot_ban,
                    })
                    result["fail2ban"]["total_currently_banned"] += cur_ban
                    result["fail2ban"]["total_banned_ever"] += tot_ban

    # 3. Persistent SQLite SSH failed-attempt ledger + auth.log parser
    result["ssh_auth"] = _collect_ssh_events()

    # 4. Nginx access logs web exploit probe scanner
    nginx_dir = Path("/var/log/nginx")
    if nginx_dir.exists():
        path_c: Counter = Counter()
        ip_c: Counter = Counter()
        recent_probes: list[dict] = []
        total_probes = 0
        req_re = re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+[^"]*"\s+(\d{3})')
        for logfile in sorted(nginx_dir.glob("*access*.log")):
            try:
                if logfile.stat().st_size == 0:
                    continue
                with logfile.open("rb") as fh:
                    fh.seek(0, os.SEEK_END)
                    sz = fh.tell()
                    fh.seek(max(0, sz - 500_000))
                    lines = fh.read().decode("utf-8", errors="replace").splitlines()
                for ln in lines:
                    m = req_re.match(ln)
                    if not m:
                        continue
                    ip, ts_str, method, req_path, status_s = m.groups()
                    if WEB_PROBE_RE.search(req_path):
                        total_probes += 1
                        clean_path = req_path.split("?", 1)[0][:80]
                        path_c[clean_path] += 1
                        ip_c[ip] += 1
                        recent_probes.append({
                            "time": ts_str,
                            "ip": ip,
                            "method": method,
                            "path": clean_path,
                            "status": int(status_s),
                            "log": logfile.name,
                        })
            except Exception:
                continue
        result["web_probes"]["total_detected"] = total_probes
        result["web_probes"]["top_paths"] = [{"path": k, "count": v} for k, v in path_c.most_common(8)]
        result["web_probes"]["top_ips"] = [{"ip": k, "count": v} for k, v in ip_c.most_common(8)]
        result["web_probes"]["recent"] = recent_probes[-25:][::-1]

    # 5. Cyber-defense posture controls
    control_defs = [
        ("crowdsec", "CrowdSec IDS Engine", "service", "Detects SSH/HTTP/CVE attack patterns in real time"),
        ("crowdsec-firewall-bouncer", "CrowdSec Firewall Bouncer", "service", "Auto-drops malicious IPs at nftables/iptables level"),
        ("fail2ban", "Fail2Ban (sshd + xrdp)", "service", "Bans repeated SSH & XRDP brute-force sources"),
        ("ufw", "UFW Host Firewall", "service", "Restricts inbound ports to explicitly allowed services"),
        ("unattended-upgrades", "Unattended Security Upgrades", "service", "Applies Ubuntu security patches automatically"),
        ("apt-daily-upgrade.timer", "APT Daily Security Timer", "timer", "Scheduled daily security package checks"),
        ("rkhunter", "Rootkit Hunter (rkhunter)", "binary", "Optional daily rootkit & binary integrity scanner"),
        ("aide", "AIDE File Integrity Monitor", "binary", "Optional checksum audit of /etc and system binaries"),
    ]
    for unit, label, kind, purpose in control_defs:
        active = False
        state = "not-installed"
        if kind in ("service", "timer"):
            rc_s, out_s, _ = run_cmd(["systemctl", "is-active", unit], timeout=4)
            state = (out_s or "inactive").strip().splitlines()[0] if out_s else "inactive"
            active = state == "active"
        elif kind == "binary":
            found = shutil.which(unit) is not None
            active = found
            state = "installed" if found else "not-installed"
        result["defense_controls"].append({
            "id": unit,
            "label": label,
            "kind": kind,
            "active": active,
            "state": state,
            "purpose": purpose,
        })

    return result


def _collect_ssh_events() -> dict:
    """Parse all SSH failure/probe patterns from auth.log, persist into SQLite ledger, and summarize."""
    SSH_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    ssh_port = "22"
    pw_auth_disabled = False
    try:
        rc_t, out_t, _ = run_cmd(["sshd", "-T"], timeout=5)
        if rc_t == 0 and out_t:
            m_port = re.search(r"^port\s+(\d+)", out_t, re.M | re.I)
            if m_port:
                ssh_port = m_port.group(1)
            pw_auth_disabled = bool(re.search(r"^passwordauthentication\s+no\b", out_t, re.M | re.I))
        else:
            cfg_text = Path("/etc/ssh/sshd_config").read_text(encoding="utf-8", errors="replace")
            m_port = re.search(r"^\s*Port\s+(\d+)", cfg_text, re.M)
            if m_port:
                ssh_port = m_port.group(1)
            pw_auth_disabled = bool(re.search(r"^\s*PasswordAuthentication\s+no\b", cfg_text, re.M | re.I))
    except Exception:
        pass

    summary: dict = {
        "ssh_port": ssh_port,
        "password_auth_disabled": pw_auth_disabled,
        "total_recorded_failed": 0,
        "failed_last_24h": 0,
        "failed_last_7d": 0,
        "failed_password_count": 0,
        "invalid_user_count": 0,
        "preauth_probe_count": 0,
        "key_failed_count": 0,
        "hourly_24h": [{"hour": h, "count": 0} for h in range(24)],
        "daily_7d": [],
        "distributed_campaigns": [],
        "cross_subnet_bursts": [],
        "top_targeted_users": [],
        "top_failed_ips": [],
        "recent_failed": [],
        "recent_accepted": [],
    }

    conn = sqlite3.connect(SSH_DB_PATH, timeout=5)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ssh_failed_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_iso TEXT NOT NULL,
                ts_epoch INTEGER NOT NULL,
                ip TEXT NOT NULL,
                port TEXT NOT NULL DEFAULT '',
                username TEXT NOT NULL DEFAULT '',
                category TEXT NOT NULL,
                reason TEXT NOT NULL,
                pid TEXT NOT NULL DEFAULT '',
                UNIQUE(ts_iso, ip, pid, category)
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ssh_ts ON ssh_failed_events(ts_epoch DESC);")

        # Regexes for ISO-8601 rsyslog sshd lines
        line_re = re.compile(r"^(\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+sshd\[(\d+)\]:\s+(.*)$")
        re_fail_pw = re.compile(r"Failed password for (invalid user )?(\S+) from (\S+) port (\d+)")
        re_fail_key = re.compile(r"Failed publickey for (invalid user )?(\S+) from (\S+) port (\d+)")
        re_inv_user = re.compile(r"Invalid user (\S+) from (\S+) port (\d+)")
        re_max_auth = re.compile(r"maximum authentication attempts exceeded for (?:invalid user )?(\S+) from (\S+) port (\d+)")
        re_conn_user = re.compile(r"(?:Connection closed|Disconnected) (?:by|from) (authenticating|invalid) user (\S+) (\S+) port (\d+)")
        re_preauth_ip = re.compile(r"(?:Connection closed|Connection reset) by (\S+) port (\d+)(?: \[preauth\])?")
        re_negotiate = re.compile(r"Unable to negotiate with (\S+) port (\d+):\s*(.+)")
        re_banner = re.compile(r"banner exchange: Connection from (\S+) port (\d+):\s*(.+)")
        re_no_ident = re.compile(r"Did not receive identification string from (\S+) port (\d+)")
        re_acc = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port (\d+)")

        new_rows: list[tuple] = []
        accepted: list[dict] = []

        auth_log = Path("/var/log/auth.log")
        if auth_log.exists():
            with auth_log.open("r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    if "sshd[" not in ln:
                        continue
                    m = line_re.match(ln)
                    if not m:
                        continue
                    ts_iso, pid, msg = m.groups()
                    if "Postponed publickey" in msg or "Starting session:" in msg or "Close session:" in msg:
                        continue

                    m_a = re_acc.search(msg)
                    if m_a:
                        accepted.append({
                            "time": ts_iso,
                            "method": m_a.group(1),
                            "user": m_a.group(2),
                            "ip": m_a.group(3),
                        })
                        continue

                    try:
                        ts_epoch = int(datetime.fromisoformat(ts_iso).timestamp())
                    except Exception:
                        ts_epoch = int(datetime.now(timezone.utc).timestamp())

                    m_fp = re_fail_pw.search(msg)
                    if m_fp:
                        new_rows.append((ts_iso, ts_epoch, m_fp.group(3), m_fp.group(4), m_fp.group(2), "password", "Failed password", pid))
                        continue
                    m_fk = re_fail_key.search(msg)
                    if m_fk:
                        new_rows.append((ts_iso, ts_epoch, m_fk.group(3), m_fk.group(4), m_fk.group(2), "publickey", "Failed publickey", pid))
                        continue
                    m_iu = re_inv_user.search(msg)
                    if m_iu:
                        new_rows.append((ts_iso, ts_epoch, m_iu.group(2), m_iu.group(3), m_iu.group(1), "invalid_user", "Invalid username", pid))
                        continue
                    m_ma = re_max_auth.search(msg)
                    if m_ma:
                        new_rows.append((ts_iso, ts_epoch, m_ma.group(2), m_ma.group(3), m_ma.group(1), "password", "Max auth attempts exceeded", pid))
                        continue
                    m_cu = re_conn_user.search(msg)
                    if m_cu:
                        cat = "invalid_user" if m_cu.group(1) == "invalid" else "preauth"
                        new_rows.append((ts_iso, ts_epoch, m_cu.group(3), m_cu.group(4), m_cu.group(2), cat, f"Disconnected ({m_cu.group(1)} user)", pid))
                        continue
                    m_neg = re_negotiate.search(msg)
                    if m_neg:
                        new_rows.append((ts_iso, ts_epoch, m_neg.group(1), m_neg.group(2), "", "probe", f"Unable to negotiate: {m_neg.group(3)[:100]}", pid))
                        continue
                    m_ban = re_banner.search(msg)
                    if m_ban:
                        new_rows.append((ts_iso, ts_epoch, m_ban.group(1), m_ban.group(2), "", "probe", f"Invalid banner exchange: {m_ban.group(3)[:100]}", pid))
                        continue
                    m_ni = re_no_ident.search(msg)
                    if m_ni:
                        new_rows.append((ts_iso, ts_epoch, m_ni.group(1), m_ni.group(2), "", "probe", "No SSH identification string", pid))
                        continue
                    m_pa = re_preauth_ip.search(msg)
                    if m_pa and ("[preauth]" in msg or "Connection closed by" in msg):
                        # Ignore local/authenticated disconnects that lack an IP
                        ip_cand = m_pa.group(1)
                        if re.match(r"^[0-9a-fA-F:.]+$", ip_cand):
                            new_rows.append((ts_iso, ts_epoch, ip_cand, m_pa.group(2), "", "probe", "Pre-auth connection closed/reset", pid))
                            continue

        if new_rows:
            conn.executemany(
                """
                INSERT OR IGNORE INTO ssh_failed_events
                (ts_iso, ts_epoch, ip, port, username, category, reason, pid)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                new_rows,
            )
            # Retain 90 days of history
            cutoff = int(datetime.now(timezone.utc).timestamp()) - (90 * 86400)
            conn.execute("DELETE FROM ssh_failed_events WHERE ts_epoch < ?", (cutoff,))
            conn.commit()

        now_epoch = int(datetime.now(timezone.utc).timestamp())
        summary["total_recorded_failed"] = conn.execute("SELECT COUNT(*) FROM ssh_failed_events").fetchone()[0]
        summary["failed_last_24h"] = conn.execute("SELECT COUNT(*) FROM ssh_failed_events WHERE ts_epoch >= ?", (now_epoch - 86400,)).fetchone()[0]
        summary["failed_last_7d"] = conn.execute("SELECT COUNT(*) FROM ssh_failed_events WHERE ts_epoch >= ?", (now_epoch - 7 * 86400,)).fetchone()[0]

        for cat, cnt in conn.execute("SELECT category, COUNT(*) FROM ssh_failed_events GROUP BY category").fetchall():
            if cat == "password":
                summary["failed_password_count"] = cnt
            elif cat == "invalid_user":
                summary["invalid_user_count"] = cnt
            elif cat == "publickey":
                summary["key_failed_count"] = cnt
            else:
                summary["preauth_probe_count"] += cnt

        summary["top_failed_ips"] = [
            {"ip": ip, "count": cnt, "last_seen": last_ts}
            for ip, cnt, last_ts in conn.execute(
                "SELECT ip, COUNT(*) as c, MAX(ts_iso) FROM ssh_failed_events GROUP BY ip ORDER BY c DESC LIMIT 10"
            ).fetchall()
        ]
        summary["top_targeted_users"] = [
            {"user": u, "count": cnt}
            for u, cnt in conn.execute(
                "SELECT username, COUNT(*) as c FROM ssh_failed_events WHERE username != '' GROUP BY username ORDER BY c DESC LIMIT 10"
            ).fetchall()
        ]
        summary["recent_failed"] = [
            {
                "time": ts_iso,
                "ip": ip,
                "port": port,
                "user": user or "—",
                "category": cat,
                "reason": reason,
            }
            for ts_iso, ip, port, user, cat, reason in conn.execute(
                "SELECT ts_iso, ip, port, username, category, reason FROM ssh_failed_events ORDER BY ts_epoch DESC, id DESC LIMIT 100"
            ).fetchall()
        ]

        # 24-hour hourly & 7-day daily chart series
        hourly_bins = [0] * 24
        now_local = datetime.now().astimezone()
        daily_map: dict[str, int] = {}
        for offset in range(6, -1, -1):
            day_key = datetime.fromtimestamp(now_epoch - offset * 86400).astimezone().strftime("%Y-%m-%d")
            daily_map[day_key] = 0

        rows_7d = conn.execute(
            "SELECT ts_iso, ts_epoch, ip, username, category, reason FROM ssh_failed_events WHERE ts_epoch >= ? ORDER BY ts_epoch ASC",
            (now_epoch - 7 * 86400,),
        ).fetchall()

        for ts_iso, ts_epoch, _ip, _u, _cat, _reason in rows_7d:
            try:
                local_dt = datetime.fromtimestamp(ts_epoch).astimezone()
                if now_epoch - ts_epoch <= 86400:
                    hourly_bins[local_dt.hour] += 1
                dk = local_dt.strftime("%Y-%m-%d")
                if dk in daily_map:
                    daily_map[dk] += 1
            except Exception:
                pass

        summary["hourly_24h"] = [{"hour": h, "count": hourly_bins[h]} for h in range(24)]
        summary["daily_7d"] = [{"date": k, "label": k[5:], "count": v} for k, v in daily_map.items()]

        # Distributed Brute-Force & Coordinated Campaign Estimator
        clusters: dict[str, list[tuple]] = {}
        for row in rows_7d:
            ts_iso, ts_epoch, ip_str, uname, cat, reason = row
            try:
                addr = ipaddress.ip_address(ip_str)
                prefix = str(ipaddress.ip_network(f"{addr}/24" if addr.version == 4 else f"{addr}/32", strict=False))
            except ValueError:
                prefix = ip_str
            clusters.setdefault(prefix, []).append(row)

        campaigns: list[dict] = []
        for prefix, evs in clusters.items():
            ips = sorted({r[2] for r in evs})
            if len(ips) < 2 and len(evs) < 4:
                continue
            epochs = sorted(r[1] for r in evs)
            span_sec = max(0, epochs[-1] - epochs[0])
            gaps = [epochs[i + 1] - epochs[i] for i in range(len(epochs) - 1)]
            median_gap = sorted(gaps)[len(gaps) // 2] if gaps else span_sec
            reasons = Counter(r[5] for r in evs)
            users = sorted({r[3] for r in evs if r[3]})
            top_reason, top_reason_cnt = reasons.most_common(1)[0]

            # Transparent 0-100 likelihood score
            score = 0
            factors: list[str] = []
            if len(ips) >= 2:
                ip_pts = min(45, 20 + (len(ips) - 1) * 15)
                score += ip_pts
                factors.append(f"{len(ips)} distinct IPs in same subnet ({prefix})")
            if median_gap <= 120:
                score += 25
                factors.append(f"Tight synchronized burst (median gap {median_gap}s)")
            elif median_gap <= 900:
                score += 18
                factors.append(f"Short burst window (median gap {median_gap // 60}m)")
            elif span_sec <= 86400:
                score += 10
                factors.append("Repeated hits within 24h")

            if top_reason_cnt >= 2:
                score += 15
                factors.append(f"Identical probe fingerprint ({top_reason[:48]})")
            if len(evs) >= 3:
                score += min(15, len(evs) * 3)
            if users:
                score = min(100, score + 10)
                factors.append(f"Targeted user(s): {', '.join(users[:4])}")
            score = min(100, score)

            verdict = (
                "High — Coordinated Distributed Campaign"
                if score >= 70
                else "Medium — Likely Botnet / Scanner Cluster"
                if score >= 45
                else "Low — Scattered / Repeat Source"
            )
            campaigns.append({
                "prefix": prefix,
                "score": score,
                "verdict": verdict,
                "distinct_ip_count": len(ips),
                "ips": ips[:8],
                "total_attempts": len(evs),
                "span_seconds": span_sec,
                "median_gap_seconds": median_gap,
                "top_reason": top_reason,
                "targeted_users": users[:6],
                "factors": factors,
                "last_seen": evs[-1][0],
                "ban_cmd": f"sudo cscli decisions add --range {prefix} --duration 24h --reason distributed-ssh-probe",
            })

        campaigns.sort(key=lambda c: (c["score"], c["distinct_ip_count"], c["total_attempts"]), reverse=True)
        summary["distributed_campaigns"] = campaigns[:10]

        # Cross-subnet synchronized burst detector (>= 3 distinct /24s within 10 minutes)
        bursts: list[dict] = []
        i = 0
        while i < len(rows_7d):
            start_ep = rows_7d[i][1]
            j = i
            sub_set = set()
            ip_set = set()
            while j < len(rows_7d) and rows_7d[j][1] - start_ep <= 600:
                ip_s = rows_7d[j][2]
                ip_set.add(ip_s)
                try:
                    a = ipaddress.ip_address(ip_s)
                    sub_set.add(str(ipaddress.ip_network(f"{a}/24" if a.version == 4 else f"{a}/32", strict=False)))
                except ValueError:
                    sub_set.add(ip_s)
                j += 1
            if len(sub_set) >= 3:
                bursts.append({
                    "started_at": rows_7d[i][0],
                    "ended_at": rows_7d[j - 1][0],
                    "distinct_subnets": len(sub_set),
                    "distinct_ips": len(ip_set),
                    "attempts": j - i,
                })
                i = j
            else:
                i += 1
        summary["cross_subnet_bursts"] = bursts[-5:][::-1]

        summary["recent_accepted"] = accepted[-15:][::-1]
    finally:
        conn.close()
        try:
            os.chmod(SSH_DB_PATH, 0o644)
        except OSError:
            pass

    return summary


def _fetch_upstream_advisories(previous: dict | None, force_remote: bool) -> dict:
    """Fetch CISA KEV + Ubuntu Security Notices (cached 6 hours)."""
    now_utc = datetime.now(timezone.utc)
    if not force_remote and previous and previous.get("advisories_checked_at"):
        try:
            prev_dt = datetime.fromisoformat(previous["advisories_checked_at"])
            if (now_utc - prev_dt).total_seconds() < ADVISORY_CACHE_TTL_SECONDS and (
                previous.get("cisa_kev") or previous.get("ubuntu_usn")
            ):
                return {
                    "advisories_checked_at": previous.get("advisories_checked_at"),
                    "cisa_kev": previous.get("cisa_kev") or [],
                    "ubuntu_usn": previous.get("ubuntu_usn") or [],
                    "advisories_from_cache": True,
                }
        except Exception:
            pass

    cisa_items: list[dict] = []
    usn_items: list[dict] = []

    # CISA KEV JSON
    try:
        req = urllib.request.Request(CISA_KEV_URL, headers={"User-Agent": "NexusVPS-Ops/2.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            kev = json.loads(resp.read().decode("utf-8", errors="replace"))
        vulns = kev.get("vulnerabilities") or []
        matched = []
        for v in vulns:
            hay = f"{v.get('vendorProject', '')} {v.get('product', '')} {v.get('vulnerabilityName', '')} {v.get('shortDescription', '')}"
            if STACK_CVE_RE.search(hay):
                matched.append({
                    "cve": v.get("cveID"),
                    "vendor": v.get("vendorProject"),
                    "product": v.get("product"),
                    "name": v.get("vulnerabilityName"),
                    "date_added": v.get("dateAdded"),
                    "due_date": v.get("dueDate"),
                    "action": v.get("requiredAction"),
                    "ransomware": v.get("knownRansomwareCampaignUse"),
                })
        matched.sort(key=lambda x: x.get("date_added") or "", reverse=True)
        cisa_items = matched[:15]
    except Exception:
        if previous:
            cisa_items = previous.get("cisa_kev") or []

    # Ubuntu Security Notices RSS
    try:
        req = urllib.request.Request(UBUNTU_USN_RSS, headers={"User-Agent": "NexusVPS-Ops/2.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            xml_bytes = resp.read()
        root = ET.fromstring(xml_bytes)
        for item in root.findall(".//item")[:25]:
            title = (item.findtext("title") or "").strip()
            link = (item.findtext("link") or "").strip()
            pub = (item.findtext("pubDate") or "").strip()
            desc = re.sub(r"<[^>]+>", " ", (item.findtext("description") or "")).strip()
            desc = re.sub(r"\s+", " ", desc)[:220]
            relevant = bool(STACK_CVE_RE.search(title + " " + desc))
            usn_items.append({
                "title": title,
                "link": link,
                "published": pub,
                "summary": desc,
                "stack_relevant": relevant,
            })
        # Put stack-relevant USNs first while keeping recent ones visible
        usn_items.sort(key=lambda x: (not x["stack_relevant"],), reverse=False)
        usn_items = usn_items[:15]
    except Exception:
        if previous:
            usn_items = previous.get("ubuntu_usn") or []

    return {
        "advisories_checked_at": now_utc.isoformat(),
        "cisa_kev": cisa_items,
        "ubuntu_usn": usn_items,
        "advisories_from_cache": False,
    }


def collect_system_updates(previous: dict | None, force_remote: bool) -> dict:
    """Collect upgradable APT packages, reboot status, and upstream CVE advisories."""
    packages: list[dict] = []
    security_count = 0
    critical_stack_count = 0

    rc, out, _ = run_cmd(["apt", "list", "--upgradable"], timeout=15)
    if rc == 0:
        pkg_re = re.compile(r"^([^/\s]+)/(\S+)\s+(\S+)\s+(\S+)\s+\[upgradable from:\s*([^\]]+)\]")
        for ln in out.splitlines():
            m = pkg_re.match(ln.strip())
            if not m:
                continue
            name, pocket, new_ver, arch, cur_ver = m.groups()
            is_sec = "security" in pocket.lower()
            is_crit = bool(CRITICAL_PKG_RE.match(name))
            if is_sec:
                security_count += 1
            if is_crit:
                critical_stack_count += 1
            priority = "critical" if (is_sec and is_crit) else "high" if (is_sec or is_crit) else "standard"
            packages.append({
                "name": name,
                "pocket": pocket,
                "current": cur_ver,
                "candidate": new_ver,
                "arch": arch,
                "is_security": is_sec,
                "is_critical_stack": is_crit,
                "priority": priority,
            })

    rank = {"critical": 0, "high": 1, "standard": 2}
    packages.sort(key=lambda p: (rank[p["priority"]], p["name"]))

    reboot_required = Path("/var/run/reboot-required").exists()
    reboot_pkgs: list[str] = []
    rp_file = Path("/var/run/reboot-required.pkgs")
    if rp_file.exists():
        try:
            reboot_pkgs = [x.strip() for x in rp_file.read_text(encoding="utf-8", errors="replace").splitlines() if x.strip()]
        except Exception:
            pass

    advisories = _fetch_upstream_advisories(previous, force_remote)

    update_running = False
    if UPDATE_LOCK.exists():
        try:
            with UPDATE_LOCK.open("r+") as fh:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except BlockingIOError:
                    update_running = True
        except Exception:
            pass

    update_log_lines: list[str] = []
    update_log_updated = None
    if UPDATE_LOG.exists():
        try:
            st = UPDATE_LOG.stat()
            update_log_updated = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
            raw = UPDATE_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
            update_log_lines = [redact_line(ln) for ln in raw[-120:]]
        except Exception as exc:
            update_log_lines = [f"Failed to read update log: {exc}"]

    return {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "total_upgradable": len(packages),
        "security_count": security_count,
        "critical_stack_count": critical_stack_count,
        "reboot_required": reboot_required,
        "reboot_pkgs": reboot_pkgs,
        "packages": packages[:80],
        "update_running": update_running,
        "update_log_exists": UPDATE_LOG.exists(),
        "update_log_updated_at": update_log_updated,
        "update_log_lines": update_log_lines,
        **advisories,
    }


def collect_ssl_certs() -> list[dict]:
    live_dir = Path("/etc/letsencrypt/live")
    certs: list[dict] = []
    if not live_dir.exists():
        return certs
    now = datetime.now(timezone.utc)
    for entry in sorted(live_dir.iterdir()):
        if not entry.is_dir():
            continue
        pem = entry / "fullchain.pem"
        if not pem.exists():
            continue
        rc, out, _ = run_cmd(["openssl", "x509", "-in", str(pem), "-enddate", "-subject", "-noout"], timeout=5)
        if rc != 0:
            continue
        expires_at = None
        days_left = None
        m = re.search(r"notAfter=(.+)", out)
        if m:
            date_str = m.group(1).strip()
            for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
                try:
                    dt = datetime.strptime(date_str, fmt).replace(tzinfo=timezone.utc)
                    expires_at = dt.isoformat()
                    days_left = int((dt - now).total_seconds() // 86400)
                    break
                except ValueError:
                    pass
        status = "ok"
        if days_left is not None:
            if days_left < 7:
                status = "critical"
            elif days_left < 21:
                status = "warning"
        certs.append({
            "domain": entry.name,
            "expires_at": expires_at,
            "days_left": days_left,
            "status": status,
        })
    return certs


def write_atomic_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o755)
    fd, tmp_name = tempfile.mkstemp(prefix=".status-", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect non-secret VPS status snapshot.")
    parser.add_argument("--force-remote", action="store_true", help="Bypass 30-min cache for Google Drive rclone/restic checks.")
    parser.add_argument("--output", default=str(OUTPUT_PATH), help="Output JSON snapshot path.")
    args = parser.parse_args()

    out_path = Path(args.output)
    previous_gdrive = None
    previous_updates = None
    if out_path.exists():
        try:
            prev_data = json.loads(out_path.read_text(encoding="utf-8"))
            previous_gdrive = prev_data.get("gdrive_restic")
            previous_updates = prev_data.get("system_updates")
        except Exception:
            pass

    cfg = parse_backup_config()
    snapshot = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "server_timezone": datetime.now().astimezone().tzname() or "UTC",
        "backup_config": cfg,
        "backup_log": collect_backup_log(),
        "local_restic": collect_local_restic(cfg["local_repo"]),
        "gdrive_restic": collect_gdrive_remote(
            cfg["gdrive_repo"], cfg["gdrive_cap_bytes"], previous_gdrive, args.force_remote, cfg.get("remote_root", GDRIVE_REMOTE_ROOT)
        ),
        "restore_status": collect_restore_status(),
        "security_threats": collect_security_threats(),
        "system_updates": collect_system_updates(previous_updates, args.force_remote),
        "crons": collect_crons(),
        "ssl_certs": collect_ssl_certs(),
    }

    write_atomic_json(out_path, snapshot)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
