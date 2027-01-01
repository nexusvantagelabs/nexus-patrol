"""FastAPI application for Nexus Patrol — VPS Operations & Security Console."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from app.cron_utils import compute_next_run, describe_schedule
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .advisor import build_threat_advice, enrich_alert_advice, enrich_package_risks
from .auth import (
    COOKIE_NAME,
    OTP_CODE_RE,
    check_rate_limit,
    clear_login_failures,
    clear_pending_otp,
    clear_session_cookie,
    create_whatsapp_otp,
    load_auth_config,
    record_login_failure,
    require_auth,
    send_whatsapp_otp,
    set_session_cookie,
    verify_credentials,
    verify_session_token,
    verify_whatsapp_otp,
)

from .config import get_protected_networks, load_config
from .demo import (
    demo_containers,
    demo_local_archives,
    demo_processes,
    demo_services,
    demo_snapshot,
    demo_telemetry_points,
    demo_vps_metrics,
)
from .metrics import (
    MetricsHistory,
    compute_cron_hourly_distribution,
    compute_health_score,
    get_docker_containers,
    get_systemd_services,
    get_top_processes,
    get_vps_metrics,
    parse_backup_runs,
    scan_local_backup_dirs,
)

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
DEMO_MODE = os.environ.get("NEXUS_PATROL_DEMO", "").strip().lower() in {"1", "true", "yes"}
SNAPSHOT_PATH = Path(os.environ.get("VPS_DASHBOARD_SNAPSHOT", "/var/lib/vps-dashboard/status.json"))
ACTION_HELPER = Path("/usr/local/sbin/vps-dashboard-action")
RESTORE_REQUEST_PATH = Path(os.environ.get("VPS_DASHBOARD_RESTORE_REQUEST", "/var/lib/vps-dashboard/restore-requests/restore-request.json"))
BAN_REQUEST_PATH = Path("/var/lib/vps-dashboard/ban-requests/ban-request.json")
POLICY_REQUEST_PATH = Path("/var/lib/vps-dashboard/ban-requests/policy-request.json")
POLICY_FILE = Path("/etc/vps-backup/policy.conf")
BACKUP_CRON_FILE = Path("/etc/cron.d/vps-backup")
SNAP_ID_RE = re.compile(r"^(latest|[a-f0-9]{8,64})$")
PROTECTED_BAN_NETS = get_protected_networks()

history = MetricsHistory(maxlen=60) if not DEMO_MODE else None
_action_lock = threading.Lock()
_action_state: dict[str, Any] = {
    "refresh_running": False,
    "refresh_scope": None,
    "last_action_message": None,
    "last_action_at": None,
}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if history is not None:
        history.start(interval=5.0)
    yield
    if history is not None:
        history.stop()


app = FastAPI(title="Nexus Patrol — VPS Operations & Security Console", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def load_snapshot() -> tuple[dict[str, Any], int | None, bool]:
    if DEMO_MODE:
        return demo_snapshot(), 42, True
    if not SNAPSHOT_PATH.exists():
        return {}, None, False
    try:
        raw = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))
        age = None
        gen = raw.get("generated_at")
        if gen:
            dt = datetime.fromisoformat(gen)
            age = max(0, int((datetime.now(timezone.utc) - dt).total_seconds()))
        return raw, age, True
    except Exception:
        return {}, None, False


def build_alerts(vps: dict[str, Any], snap: dict[str, Any], containers: list[dict[str, Any]], services: list[dict[str, Any]], snap_available: bool, snap_age: int | None) -> list[dict[str, str]]:
    alerts: list[dict[str, str]] = []
    if not snap_available:
        alerts.append({
            "level": "warning",
            "title": "Collector snapshot not found",
            "detail": "Run sudo bash dashboard/install.sh to enable root-owned restic, Google Drive, SSL, and cron collection.",
        })
    elif snap_age is not None and snap_age > 1200:
        alerts.append({
            "level": "warning",
            "title": "Collector snapshot is stale",
            "detail": f"Last updated {snap_age // 60} minutes ago. Verify vps-dashboard-collect.timer is running.",
        })

    disk_root = next((d for d in vps.get("disks", []) if d["mountpoint"] == "/"), None)
    if disk_root:
        if disk_root["percent"] >= 90:
            alerts.append({"level": "critical", "title": "Root disk critically full", "detail": f"/ is at {disk_root['percent']}%."})
        elif disk_root["percent"] >= 80:
            alerts.append({"level": "warning", "title": "Root disk usage elevated", "detail": f"/ is at {disk_root['percent']}%."})

    if vps["memory"]["percent"] >= 90:
        alerts.append({"level": "warning", "title": "Memory usage high", "detail": f"RAM is at {vps['memory']['percent']}%."})

    unhealthy = [c["name"] for c in containers if c["health"] == "unhealthy"]
    if unhealthy:
        alerts.append({"level": "critical", "title": f"{len(unhealthy)} unhealthy Docker container(s)", "detail": ", ".join(unhealthy[:5])})

    blog = snap.get("backup_log") or {}
    if blog.get("status") == "error":
        alerts.append({"level": "critical", "title": "Last VPS backup reported errors", "detail": "Inspect the Backup Log in the Google Drive or Local Backups tab."})
    elif blog.get("status") == "pending_first_run":
        sched = (snap.get("backup_config") or {}).get("schedule_human") or "03:00 daily"
        alerts.append({"level": "info", "title": "First automated backup pending", "detail": f"Restic repositories are initialized. Scheduled for {sched}, or click 'Run Backup Now' to seed your first snapshot."})

    gdrive = snap.get("gdrive_restic") or {}
    cap = gdrive.get("cap_bytes") or 0
    used = gdrive.get("used_bytes") or 0
    if cap > 0 and used >= cap:
        alerts.append({"level": "critical", "title": "Google Drive backup cap reached", "detail": "Folder reached the 900 GiB safety cap; uploads are paused."})
    elif cap > 0 and used >= cap * 0.85:
        alerts.append({"level": "warning", "title": "Google Drive backup nearing cap", "detail": f"Using {(used / (1024**3)):.1f} GiB of {(cap / (1024**3)):.0f} GiB safety cap."})

    saw_client_id_notice = False
    for notice in (gdrive.get("notices") or []):
        if "shared Google Drive client_id" in notice and not saw_client_id_notice:
            saw_client_id_notice = True
            alerts.append({
                "level": "warning",
                "title": "Reminder: Create your own Google Cloud API project (dedicated client_id)",
                "detail": "rclone is using its shared Google Drive client_id. Create a private Google Cloud project + OAuth Desktop client_id for dedicated speed/rate limits before 1 April 2027 (see Google Drive tab for steps).",
            })
    if gdrive.get("remote_configured") and gdrive.get("private_client_id") is False and not saw_client_id_notice and not gdrive.get("error"):
        alerts.append({
            "level": "info",
            "title": "Google Drive API client check",
            "detail": "Could not confirm a private client_id/client_secret in rclone.conf. See the Google Drive tab to verify.",
        })

    for cert in (snap.get("ssl_certs") or []):
        if cert.get("status") == "critical":
            alerts.append({"level": "critical", "title": f"SSL expiring soon: {cert['domain']}", "detail": f"Only {cert.get('days_left')} day(s) remaining."})
        elif cert.get("status") == "warning":
            alerts.append({"level": "warning", "title": f"SSL renewal due soon: {cert['domain']}", "detail": f"{cert.get('days_left')} days remaining."})

    # Optional note for inactive services that might be intentionally stopped — keep low-noise
    down_core = [s["label"] for s in services if s["unit"] in {"nginx", "docker", "cron", "php8.3-fpm", "redis-server"} and not s["active"]]
    if down_core:
        alerts.append({"level": "critical", "category": "resource", "title": "Core service inactive", "detail": ", ".join(down_core)})

    # Security & System Update alerts
    sec = snap.get("security_threats") or {}
    cs = sec.get("crowdsec") or {}
    if (cs.get("active_ban_count") or 0) > 0:
        alerts.append({
            "level": "info",
            "category": "security",
            "title": f"CrowdSec actively blocking {cs['active_ban_count']} malicious IP(s)",
            "detail": f"{cs.get('alert_count', 0)} recent intrusion alerts captured across SSH & HTTP scenarios.",
        })
    f2b = sec.get("fail2ban") or {}
    if (f2b.get("total_currently_banned") or 0) > 0:
        alerts.append({
            "level": "info",
            "category": "security",
            "title": f"Fail2Ban currently blocking {f2b['total_currently_banned']} IP(s)",
            "detail": f"Active jails: {', '.join(j['name'] for j in f2b.get('jails', []))}.",
        })
    ssh = sec.get("ssh_auth") or {}
    ssh_fails = (ssh.get("failed_password_count") or 0) + (ssh.get("invalid_user_count") or 0)
    if ssh_fails >= 50:
        alerts.append({
            "level": "warning",
            "category": "security",
            "title": f"Elevated SSH brute-force activity ({ssh_fails} failed attempts in recent auth.log)",
            "detail": "Review the Threat & Intrusion tab for targeted accounts and attacking IPs.",
        })
    probes = (sec.get("web_probes") or {}).get("total_detected") or 0
    if probes >= 25:
        alerts.append({
            "level": "info",
            "category": "security",
            "title": f"{probes} web exploit/scanner probes logged by Nginx",
            "detail": "Automated bots scanning for /.env, wp-login, phpunit, or config files.",
        })

    upd = snap.get("system_updates") or {}
    if upd.get("reboot_required"):
        alerts.append({
            "level": "warning",
            "category": "updates",
            "title": "System reboot required to activate updated kernel/libraries",
            "detail": ", ".join((upd.get("reboot_pkgs") or [])[:6]) or "Pending security kernel update.",
        })
    if (upd.get("security_count") or 0) > 0:
        alerts.append({
            "level": "warning",
            "category": "updates",
            "title": f"{upd['security_count']} Ubuntu security package update(s) available",
            "detail": "Review Security Updates tab and run apt upgrade during a maintenance window.",
        })
    elif (upd.get("critical_stack_count") or 0) > 0:
        alerts.append({
            "level": "info",
            "category": "updates",
            "title": f"{upd['critical_stack_count']} priority stack package update(s) available",
            "detail": f"{upd.get('total_upgradable', 0)} total upgradable packages (including CrowdSec / core security packages).",
        })

    # Ensure every alert carries a category and plain-English advice
    for idx, a in enumerate(alerts):
        if "category" not in a:
            t = (a.get("title") or "").lower()
            if any(k in t for k in ("ssl", "crowdsec", "fail2ban", "ssh", "probe", "client_id")):
                a["category"] = "security"
            elif any(k in t for k in ("backup", "drive", "restic")):
                a["category"] = "backup"
            else:
                a["category"] = "resource"
        alerts[idx] = enrich_alert_advice(a, snap=snap)

    return alerts


class UpdateRequest(BaseModel):
    confirm: bool = False


class BanRequest(BaseModel):
    confirm: bool = False
    action: Literal["ban", "unban"] = "ban"
    target: str
    duration: Literal["4h", "24h", "72h", "168h"] = "24h"
    reason: str = "dashboard-manual-ban"


class BackupPolicyRequest(BaseModel):
    confirm: bool = False
    target: Literal["local", "gdrive", "both"] = "local"
    frequency: Literal["daily", "twice_daily", "every_6h", "every_4h"] = "daily"
    start_hour: int = Field(3, ge=0, le=23)
    minute: int = Field(0, ge=0, le=59)
    keep_hourly: int = Field(0, ge=0, le=48)
    keep_daily: int = Field(7, ge=1, le=60)
    keep_weekly: int = Field(4, ge=0, le=26)
    keep_monthly: int = Field(6, ge=0, le=36)


FREQ_RUNS = {"daily": 1, "twice_daily": 2, "every_6h": 4, "every_4h": 6}


def _enrich_vault_policy(pol: dict) -> dict:
    hours = sorted({int(h) for h in (pol.get("hours") or [3]) if 0 <= int(h) <= 23}) or [3]
    minute = int(pol.get("minute", 0))
    n = len(hours)
    sched_str = f"{minute} {','.join(str(h) for h in hours)} * * *"
    pol["hours"] = hours
    pol["minute"] = minute
    pol["frequency"] = {1: "daily", 2: "twice_daily", 4: "every_6h", 6: "every_4h"}.get(n, "custom")
    pol["start_hour"] = hours[0]
    pol["schedule"] = sched_str
    pol["schedule_human"] = describe_schedule(sched_str)
    pol["next_run"] = compute_next_run(sched_str)
    pol["max_snapshots_estimate"] = (
        int(pol["keep_hourly"]) + int(pol["keep_daily"]) + int(pol["keep_weekly"]) + int(pol["keep_monthly"])
    )
    return pol


def read_backup_policy() -> dict:
    base = {
        "hours": [3], "minute": 0,
        "keep_hourly": 0, "keep_daily": 7, "keep_weekly": 4, "keep_monthly": 6,
    }
    local = dict(base)
    gdrive = dict(base)
    source = "defaults"

    try:
        for ln in BACKUP_CRON_FILE.read_text(encoding="utf-8").splitlines():
            ln = ln.strip()
            if not ln or ln.startswith("#") or "vps-backup.sh" not in ln:
                continue
            f = ln.split()
            if len(f) < 7:
                continue
            mm = int(f[0]) if f[0].isdigit() else 0
            hs = sorted({int(h) for h in f[1].split(",") if h.isdigit()}) or [3]
            arg = f[-1] if f[-1] in ("local", "gdrive", "all") else "all"
            if arg in ("local", "all"):
                local["hours"], local["minute"] = hs, mm
            if arg in ("gdrive", "all"):
                gdrive["hours"], gdrive["minute"] = hs, mm
            source = "cron"
    except Exception:
        pass

    try:
        kv = {}
        for ln in POLICY_FILE.read_text(encoding="utf-8").splitlines():
            if "=" in ln and not ln.lstrip().startswith("#"):
                k, v = ln.split("=", 1)
                kv[k.strip()] = v.strip()

        def _parse_h(raw: str, fb: list[int]) -> list[int]:
            hs = sorted({int(x) for x in raw.split(",") if x.strip().isdigit() and 0 <= int(x) <= 23})
            return hs or fb

        def _parse_i(key: str, fb: int) -> int:
            return int(kv[key]) if kv.get(key, "").isdigit() else fb

        legacy_h = _parse_h(kv.get("SCHEDULE_HOURS", ""), local["hours"])
        legacy_m = _parse_i("SCHEDULE_MINUTE", local["minute"])

        local = {
            "hours": _parse_h(kv.get("LOCAL_SCHEDULE_HOURS", ""), legacy_h),
            "minute": _parse_i("LOCAL_SCHEDULE_MINUTE", legacy_m),
            "keep_hourly": _parse_i("LOCAL_KEEP_HOURLY", _parse_i("KEEP_HOURLY", 0)),
            "keep_daily": _parse_i("LOCAL_KEEP_DAILY", _parse_i("KEEP_DAILY", 7)),
            "keep_weekly": _parse_i("LOCAL_KEEP_WEEKLY", _parse_i("KEEP_WEEKLY", 4)),
            "keep_monthly": _parse_i("LOCAL_KEEP_MONTHLY", _parse_i("KEEP_MONTHLY", 6)),
        }
        gdrive = {
            "hours": _parse_h(kv.get("GDRIVE_SCHEDULE_HOURS", ""), legacy_h),
            "minute": _parse_i("GDRIVE_SCHEDULE_MINUTE", legacy_m),
            "keep_hourly": _parse_i("GDRIVE_KEEP_HOURLY", _parse_i("KEEP_HOURLY", 0)),
            "keep_daily": _parse_i("GDRIVE_KEEP_DAILY", _parse_i("KEEP_DAILY", 7)),
            "keep_weekly": _parse_i("GDRIVE_KEEP_WEEKLY", _parse_i("KEEP_WEEKLY", 4)),
            "keep_monthly": _parse_i("GDRIVE_KEEP_MONTHLY", _parse_i("KEEP_MONTHLY", 6)),
        }
        source = "policy.conf"
    except Exception:
        pass

    local = _enrich_vault_policy(local)
    gdrive = _enrich_vault_policy(gdrive)
    return {
        "local": local,
        "gdrive": gdrive,
        "same_schedule": local["hours"] == gdrive["hours"] and local["minute"] == gdrive["minute"],
        "source": source,
    }


class LoginRequest(BaseModel):
    username: str
    password: str
    remember: bool = True


class OtpVerifyRequest(BaseModel):
    code: str
    remember: bool = True


class RefreshRequest(BaseModel):
    scope: Literal["local", "remote"] = "local"


class BackupRequest(BaseModel):
    confirm: bool = False
    mode: Literal["local", "gdrive", "all"] = "all"


class RestoreRequest(BaseModel):
    confirm: bool = False
    source: Literal["local", "gdrive"] = "local"
    snapshot_id: str = "latest"
    include_path: str = ""


@app.get("/")
def serve_index():
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/api/health")
def api_health():
    return {
        "status": "ok",
        "time": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/auth/me")
def api_auth_me(request: Request):
    if DEMO_MODE:
        return {"authenticated": True, "username": "demo", "demo": True}
    user = verify_session_token(request.cookies.get(COOKIE_NAME))
    return {"authenticated": bool(user), "username": user}


@app.post("/api/auth/login")
def api_auth_login(payload: LoginRequest, request: Request, response: Response):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(client_ip)
    if not verify_credentials(payload.username, payload.password):
        record_login_failure(client_ip)
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    clear_login_failures(client_ip)
    set_session_cookie(response, payload.username.strip(), remember=payload.remember)
    return {"authenticated": True, "username": payload.username.strip()}


@app.post("/api/auth/logout")
def api_auth_logout(response: Response):
    clear_session_cookie(response)
    return {"authenticated": False}


@app.post("/api/auth/otp/request")
def api_auth_otp_request(request: Request):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(client_ip)
    code, expires_in, cooldown = create_whatsapp_otp()
    ok, err = send_whatsapp_otp(code)
    if not ok:
        clear_pending_otp()
        raise HTTPException(status_code=502, detail=f"Could not send WhatsApp OTP: {err}")
    return {"sent": True, "expires_in": expires_in, "cooldown": cooldown}


@app.post("/api/auth/otp/verify")
def api_auth_otp_verify(payload: OtpVerifyRequest, request: Request, response: Response):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(client_ip)
    cleaned = (payload.code or "").strip()
    if not OTP_CODE_RE.match(cleaned):
        raise HTTPException(status_code=400, detail="Enter the 6-digit numeric code.")
    if not verify_whatsapp_otp(cleaned):
        record_login_failure(client_ip)
        raise HTTPException(status_code=401, detail="Invalid or expired OTP code.")
    clear_login_failures(client_ip)
    cfg = load_auth_config() or {}
    username = str(cfg.get("username") or "admin")
    set_session_cookie(response, username, remember=payload.remember)
    return {"authenticated": True, "username": username}


@app.get("/api/telemetry")
def api_telemetry(window: Literal["5m", "15m", "1h", "6h", "24h"] = "1h", _user: str = Depends(require_auth)):
    if DEMO_MODE:
        return {"window": window, "points": demo_telemetry_points(window=window, max_points=120)}
    return {
        "window": window,
        "points": history.query_window(window=window, max_points=120),
    }


@app.get("/api/overview")
def api_overview(_user: str = Depends(require_auth)):
    snap, age, available = load_snapshot()
    vps = demo_vps_metrics() if DEMO_MODE else get_vps_metrics(history)
    services = demo_services() if DEMO_MODE else get_systemd_services()
    containers = demo_containers() if DEMO_MODE else get_docker_containers()
    local_archives = demo_local_archives() if DEMO_MODE else scan_local_backup_dirs(max_files_per_dir=5)
    local_archive_total_bytes = sum(g["total_bytes"] for g in local_archives)
    local_archive_count = sum(g["file_count"] for g in local_archives)

    alerts = build_alerts(vps, snap, containers, services, available, age)
    health_score = compute_health_score(vps, snap, containers, services, available, age)
    backup_runs = parse_backup_runs((snap.get("backup_log") or {}).get("lines") or [])
    crons = snap.get("crons") or []
    upcoming = [c for c in crons if c.get("next_run")]
    upcoming.sort(key=lambda c: c["next_run"])

    healthy_containers = sum(1 for c in containers if c["state"] == "running" and c["health"] != "unhealthy")
    unhealthy_containers = sum(1 for c in containers if c["health"] == "unhealthy")
    active_services = sum(1 for s in services if s["active"])

    root_disk = next((d for d in vps.get("disks", []) if d["mountpoint"] == "/"), None)
    local_restic_bytes = (snap.get("local_restic") or {}).get("size_bytes") or 0
    disk_used = root_disk["used_bytes"] if root_disk else 0
    disk_free = root_disk["free_bytes"] if root_disk else 0
    disk_total = root_disk["total_bytes"] if root_disk else 0
    disk_other_used = max(0, disk_used - local_restic_bytes - local_archive_total_bytes)

    return {
        "snapshot_available": available,
        "snapshot_age_seconds": age,
        "snapshot_generated_at": snap.get("generated_at"),
        "helper_installed": ACTION_HELPER.exists(),
        "actions": dict(_action_state),
        "health_score": health_score,
        "storage_breakdown": {
            "total_bytes": disk_total,
            "system_apps_bytes": disk_other_used,
            "local_restic_bytes": local_restic_bytes,
            "local_archives_bytes": local_archive_total_bytes,
            "free_bytes": disk_free,
        },
        "vps": vps,
        "services_summary": {
            "active": active_services,
            "total": len(services),
            "items": services,
        },
        "docker_summary": {
            "running": sum(1 for c in containers if c["state"] == "running"),
            "healthy_or_ok": healthy_containers,
            "unhealthy": unhealthy_containers,
            "total": len(containers),
            "stacks": {
                st: sum(1 for c in containers if c["stack"] == st)
                for st in sorted({c["stack"] for c in containers})
            },
            "other": sum(1 for c in containers if c["stack"] == "Other"),
        },
        "backups_summary": {
            "config": snap.get("backup_config") or {},
            "log_status": (snap.get("backup_log") or {}).get("status", "unknown"),
            "running": bool((snap.get("backup_log") or {}).get("running")),
            "last_started_at": (snap.get("backup_log") or {}).get("last_started_at"),
            "last_completed_at": (snap.get("backup_log") or {}).get("last_completed_at"),
            "local_restic": {
                k: v for k, v in (snap.get("local_restic") or {}).items() if k != "snapshots"
            },
            "gdrive_restic": {
                k: v for k, v in (snap.get("gdrive_restic") or {}).items() if k != "snapshots"
            },
            "local_archives_bytes": local_archive_total_bytes,
            "local_archives_count": local_archive_count,
            "recent_runs": backup_runs[:6],
            "restore_staged_count": len((snap.get("restore_status") or {}).get("staged") or []),
            "restore_running": bool((snap.get("restore_status") or {}).get("running")),
        },
        "crons_summary": {
            "total": len(crons),
            "user_jobs": sum(1 for c in crons if c.get("source") == "user"),
            "cron_d": sum(1 for c in crons if c.get("source") == "cron.d"),
            "periodic": sum(1 for c in crons if c.get("source") == "periodic"),
            "timers": sum(1 for c in crons if c.get("source") == "systemd-timer"),
            "upcoming": upcoming[:8],
            "hourly": compute_cron_hourly_distribution(crons),
        },
        "ssl_certs": snap.get("ssl_certs") or [],
        "alerts": alerts,
        "security_summary": {
            "active_bans": ((snap.get("security_threats") or {}).get("crowdsec") or {}).get("active_ban_count", 0),
            "alert_count": ((snap.get("security_threats") or {}).get("crowdsec") or {}).get("alert_count", 0),
            "fail2ban_banned": ((snap.get("security_threats") or {}).get("fail2ban") or {}).get("total_currently_banned", 0),
            "web_probes": ((snap.get("security_threats") or {}).get("web_probes") or {}).get("total_detected", 0),
        },
        "updates_summary": {
            "total_upgradable": (snap.get("system_updates") or {}).get("total_upgradable", 0),
            "security_count": (snap.get("system_updates") or {}).get("security_count", 0),
            "critical_stack_count": (snap.get("system_updates") or {}).get("critical_stack_count", 0),
            "reboot_required": (snap.get("system_updates") or {}).get("reboot_required", False),
        },
    }


@app.get("/api/alerts")
def api_alerts(_user: str = Depends(require_auth)):
    snap, age, available = load_snapshot()
    vps = demo_vps_metrics() if DEMO_MODE else get_vps_metrics(history)
    services = demo_services() if DEMO_MODE else get_systemd_services()
    containers = demo_containers() if DEMO_MODE else get_docker_containers()
    alerts = build_alerts(vps, snap, containers, services, available, age)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "counts": {
            "total": len(alerts),
            "critical": sum(1 for a in alerts if a["level"] == "critical"),
            "warning": sum(1 for a in alerts if a["level"] == "warning"),
            "info": sum(1 for a in alerts if a["level"] == "info"),
        },
        "alerts": alerts,
        "defense_controls": (snap.get("security_threats") or {}).get("defense_controls") or [],
    }


@app.get("/api/security")
def api_security(_user: str = Depends(require_auth)):
    snap, age, available = load_snapshot()
    threats = snap.get("security_threats") or {}
    return {
        "snapshot_available": available,
        "snapshot_age_seconds": age,
        "threats": threats,
        "response_advice": build_threat_advice(threats),
    }


@app.get("/api/updates")
def api_updates(_user: str = Depends(require_auth)):
    snap, age, available = load_snapshot()
    raw_u = dict(snap.get("system_updates") or {})
    raw_u["packages"] = enrich_package_risks(raw_u.get("packages") or [])
    return {
        "snapshot_available": available,
        "snapshot_age_seconds": age,
        "updates": raw_u,
    }


@app.post("/api/actions/update")
def api_action_update(payload: UpdateRequest, _user: str = Depends(require_auth)):
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="Explicit confirmation required.")
    if DEMO_MODE:
        return {"status": "started", "message": "Demo mode: simulated safe APT system update."}
    if not ACTION_HELPER.exists():
        raise HTTPException(
            status_code=503,
            detail="Action helper not installed yet. Run sudo bash install.sh.",
        )
    proc = subprocess.run(
        ["sudo", "-n", str(ACTION_HELPER), "run-update"],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    if proc.returncode != 0:
        raise HTTPException(status_code=500, detail=err or out or "Failed to trigger system update.")
    with _action_lock:
        _action_state["last_action_at"] = datetime.now(timezone.utc).isoformat()
        _action_state["last_action_message"] = (
            "System update is already running." if out == "already_running" else "Safe APT system update started in background."
        )
    if out == "already_running":
        return {"status": "already_running", "message": "A system update is already in progress."}
    return {"status": "started", "detail": out, "message": "Safe APT system update started. Watch the Update Log below."}


@app.post("/api/actions/ban")
def api_action_ban(payload: BanRequest, request: Request, _user: str = Depends(require_auth)):
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="Explicit confirmation required.")
    if DEMO_MODE:
        return {"status": "completed", "action": payload.action, "target": payload.target.strip(), "message": f"Demo mode: simulated {payload.action} for {payload.target.strip()}."}
    if not ACTION_HELPER.exists():
        raise HTTPException(status_code=503, detail="Action helper not installed.")

    raw_target = payload.target.strip()
    client_ip = request.client.host if request.client else ""
    try:
        if "/" in raw_target:
            net = ipaddress.ip_network(raw_target, strict=False)
            if net.version == 4 and net.prefixlen < 24:
                raise HTTPException(status_code=400, detail="IPv4 subnet ban cannot be broader than /24.")
            if net.version == 6 and net.prefixlen < 32:
                raise HTTPException(status_code=400, detail="IPv6 subnet ban cannot be broader than /32.")
            for pnet in PROTECTED_BAN_NETS:
                if pnet.version == net.version and net.overlaps(pnet):
                    raise HTTPException(status_code=400, detail=f"Protected range blocked ({pnet}) to prevent self-lockout.")
            if client_ip:
                try:
                    c_addr = ipaddress.ip_address(client_ip)
                    if c_addr.version == net.version and c_addr in net:
                        raise HTTPException(status_code=400, detail="Cannot ban your own active client IP.")
                except ValueError:
                    pass
            norm_target = str(net)
        else:
            addr = ipaddress.ip_address(raw_target)
            for pnet in PROTECTED_BAN_NETS:
                if pnet.version == addr.version and addr in pnet:
                    raise HTTPException(status_code=400, detail=f"Protected IP blocked ({addr}) to prevent self-lockout.")
            if client_ip:
                try:
                    if ipaddress.ip_address(client_ip) == addr:
                        raise HTTPException(status_code=400, detail="Cannot ban your own active client IP.")
                except ValueError:
                    pass
            norm_target = str(addr)
    except HTTPException:
        raise
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address or CIDR range.")

    clean_reason = re.sub(r"[^A-Za-z0-9._-]", "-", payload.reason.strip())[:60] or "dashboard-manual-ban"
    BAN_REQUEST_PATH.write_text(
        json.dumps({
            "action": payload.action,
            "target": norm_target,
            "duration": payload.duration,
            "reason": clean_reason,
            "client_ip": client_ip,
        }),
        encoding="utf-8",
    )

    proc = subprocess.run(
        ["sudo", "-n", str(ACTION_HELPER), "run-ban"],
        capture_output=True,
        text=True,
        timeout=35,
        check=False,
    )
    if proc.returncode != 0:
        try:
            BAN_REQUEST_PATH.unlink(missing_ok=True)
        except Exception:
            pass
        detail = (proc.stderr or proc.stdout).strip()[:200]
        raise HTTPException(status_code=500, detail=detail or "CrowdSec ban action failed.")

    verb = "Banned" if payload.action == "ban" else "Unbanned"
    msg = f"{verb} {norm_target}" + (f" for {payload.duration} via CrowdSec." if payload.action == "ban" else " via CrowdSec.")
    with _action_lock:
        _action_state["last_action_at"] = datetime.now(timezone.utc).isoformat()
        _action_state["last_action_message"] = msg
    return {"status": "completed", "action": payload.action, "target": norm_target, "message": msg}


@app.get("/api/backup-policy")
def api_backup_policy(_user: str = Depends(require_auth)):
    return read_backup_policy()


@app.post("/api/actions/backup-policy")
def api_action_backup_policy(payload: BackupPolicyRequest, _user: str = Depends(require_auth)):
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="Explicit confirmation required.")
    if DEMO_MODE:
        return {"status": "completed", "message": "Demo mode: simulated backup policy save (nothing was written).", "policy": read_backup_policy()}
    if not ACTION_HELPER.exists():
        raise HTTPException(status_code=503, detail="Action helper not installed.")
    runs = FREQ_RUNS[payload.frequency]
    step = 24 // runs
    hours = sorted({(payload.start_hour + i * step) % 24 for i in range(runs)})
    POLICY_REQUEST_PATH.write_text(
        json.dumps({
            "target": payload.target,
            "hours": hours,
            "minute": payload.minute,
            "keep_hourly": payload.keep_hourly,
            "keep_daily": payload.keep_daily,
            "keep_weekly": payload.keep_weekly,
            "keep_monthly": payload.keep_monthly,
        }),
        encoding="utf-8",
    )
    proc = subprocess.run(
        ["sudo", "-n", str(ACTION_HELPER), "run-policy"],
        capture_output=True, text=True, timeout=35, check=False,
    )
    if proc.returncode != 0:
        try:
            POLICY_REQUEST_PATH.unlink(missing_ok=True)
        except Exception:
            pass
        detail = (proc.stderr or proc.stdout).strip()[:200]
        raise HTTPException(status_code=500, detail=detail or "Applying backup policy failed.")
    subprocess.run(["sudo", "-n", str(ACTION_HELPER), "collect"], capture_output=True, timeout=40, check=False)
    hh = ", ".join(f"{h:02d}:{payload.minute:02d}" for h in hours)
    label = {"local": "Local Vault", "gdrive": "Cloud Vault", "both": "Both vaults"}[payload.target]
    msg = f"{label} policy saved: runs at {hh} · keep {payload.keep_hourly}h/{payload.keep_daily}d/{payload.keep_weekly}w/{payload.keep_monthly}m."
    with _action_lock:
        _action_state["last_action_at"] = datetime.now(timezone.utc).isoformat()
        _action_state["last_action_message"] = msg
    return {"status": "completed", "message": msg, "policy": read_backup_policy()}


@app.get("/api/vps")
def api_vps(_user: str = Depends(require_auth)):
    snap, age, available = load_snapshot()
    return {
        "snapshot_available": available,
        "snapshot_age_seconds": age,
        "vps": demo_vps_metrics() if DEMO_MODE else get_vps_metrics(history),
        "services": demo_services() if DEMO_MODE else get_systemd_services(),
        "docker": demo_containers() if DEMO_MODE else get_docker_containers(),
        "processes": demo_processes() if DEMO_MODE else get_top_processes(limit=12),
        "ssl_certs": snap.get("ssl_certs") or [],
    }


@app.get("/api/backups")
def api_backups(_user: str = Depends(require_auth)):
    snap, age, available = load_snapshot()
    blog = snap.get("backup_log") or {"exists": False, "status": "unknown", "lines": []}
    return {
        "snapshot_available": available,
        "snapshot_age_seconds": age,
        "snapshot_generated_at": snap.get("generated_at"),
        "helper_installed": True if DEMO_MODE else ACTION_HELPER.exists(),
        "actions": dict(_action_state),
        "config": snap.get("backup_config") or {},
        "backup_log": blog,
        "backup_runs": parse_backup_runs(blog.get("lines") or []),
        "local_restic": snap.get("local_restic") or {},
        "gdrive_restic": snap.get("gdrive_restic") or {},
        "restore_status": snap.get("restore_status") or {"running": False, "staging_dir": "/var/backups/restore-staging", "staged": [], "log_lines": []},
        "local_archives": demo_local_archives() if DEMO_MODE else scan_local_backup_dirs(max_files_per_dir=40),
    }


@app.get("/api/crons")
def api_crons(_user: str = Depends(require_auth)):
    snap, age, available = load_snapshot()
    crons = snap.get("crons") or []
    return {
        "snapshot_available": available,
        "snapshot_age_seconds": age,
        "snapshot_generated_at": snap.get("generated_at"),
        "server_timezone": snap.get("server_timezone") or datetime.now().astimezone().tzname() or "UTC",
        "hourly": compute_cron_hourly_distribution(crons),
        "jobs": crons,
    }


def _run_refresh_bg(scope: str) -> None:
    cmd_arg = "collect-remote" if scope == "remote" else "collect"
    try:
        proc = subprocess.run(
            ["sudo", "-n", str(ACTION_HELPER), cmd_arg],
            capture_output=True,
            text=True,
            timeout=150,
            check=False,
        )
        with _action_lock:
            _action_state["last_action_at"] = datetime.now(timezone.utc).isoformat()
            if proc.returncode == 0:
                _action_state["last_action_message"] = (
                    "Google Drive & local snapshot refreshed." if scope == "remote" else "Local snapshot refreshed."
                )
            else:
                detail = (proc.stderr or proc.stdout).strip()[:160]
                _action_state["last_action_message"] = f"Refresh failed: {detail or 'unknown error'}"
    except Exception as exc:
        with _action_lock:
            _action_state["last_action_at"] = datetime.now(timezone.utc).isoformat()
            _action_state["last_action_message"] = f"Refresh failed: {exc}"
    finally:
        with _action_lock:
            _action_state["refresh_running"] = False
            _action_state["refresh_scope"] = None


@app.post("/api/actions/refresh")
def api_action_refresh(payload: RefreshRequest, _user: str = Depends(require_auth)):
    if DEMO_MODE:
        return {"status": "completed", "scope": payload.scope, "message": "Demo mode: synthetic snapshot refreshed."}
    if not ACTION_HELPER.exists():
        raise HTTPException(
            status_code=503,
            detail="Action helper not installed yet. Run sudo bash install.sh to enable live refreshes.",
        )
    with _action_lock:
        if _action_state["refresh_running"]:
            return {"status": "already_running", "scope": _action_state["refresh_scope"]}
        _action_state["refresh_running"] = True
        _action_state["refresh_scope"] = payload.scope

    if payload.scope == "local":
        # Local refresh is fast (~1-2s), run inline so UI sees updated data immediately
        _run_refresh_bg("local")
        return {"status": "completed", "scope": "local", "message": _action_state["last_action_message"]}

    # Remote GDrive refresh can take ~35s; run in background thread
    t = threading.Thread(target=_run_refresh_bg, args=("remote",), daemon=True)
    t.start()
    return {"status": "started", "scope": "remote", "message": "Google Drive refresh started in background (takes ~35s)."}


@app.post("/api/actions/backup")
def api_action_backup(payload: BackupRequest, _user: str = Depends(require_auth)):
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="Explicit confirmation required.")
    if DEMO_MODE:
        return {"status": "started", "mode": payload.mode, "message": f"Demo mode: simulated {payload.mode} backup."}
    if not ACTION_HELPER.exists():
        raise HTTPException(
            status_code=503,
            detail="Action helper not installed yet. Run sudo bash install.sh to enable manual backups.",
        )
    action_map = {
        "local": ("run-backup-local", "Local-only"),
        "gdrive": ("run-backup-gdrive", "Google Drive-only"),
        "all": ("run-backup-all", "Full (Local + Google Drive)"),
    }
    action_arg, label = action_map[payload.mode]
    proc = subprocess.run(
        ["sudo", "-n", str(ACTION_HELPER), action_arg],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    if proc.returncode != 0:
        raise HTTPException(status_code=500, detail=err or out or "Failed to trigger backup.")
    with _action_lock:
        _action_state["last_action_at"] = datetime.now(timezone.utc).isoformat()
        _action_state["last_action_message"] = (
            "Backup is already running." if out == "already_running" else f"{label} backup started."
        )
    if out == "already_running":
        return {"status": "already_running", "mode": payload.mode, "message": "A backup run is already in progress."}
    return {"status": "started", "mode": payload.mode, "detail": out, "message": f"{label} backup started in background."}


@app.post("/api/actions/restore")
def api_action_restore(payload: RestoreRequest, _user: str = Depends(require_auth)):
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="Explicit confirmation required.")
    if DEMO_MODE:
        return {"status": "started", "message": f"Demo mode: simulated staged restore ({payload.source}:{payload.snapshot_id})."}
    if not ACTION_HELPER.exists():
        raise HTTPException(
            status_code=503,
            detail="Action helper not installed yet. Run sudo bash install.sh to enable staged restores.",
        )

    snap_id = payload.snapshot_id.strip().lower()
    if not SNAP_ID_RE.match(snap_id):
        raise HTTPException(status_code=400, detail="Invalid snapshot ID (expected 8-64 hex characters or 'latest').")

    inc = payload.include_path.strip()
    if inc:
        if "\x00" in inc or "\n" in inc or "\r" in inc:
            raise HTTPException(status_code=400, detail="Invalid characters in include path.")
        if not inc.startswith("/"):
            raise HTTPException(status_code=400, detail="Include path must start with '/'.")
        if any(seg == ".." for seg in inc.split("/") if seg):
            raise HTTPException(status_code=400, detail="Include path must not contain '..'.")

    req_data = {
        "source": payload.source,
        "snapshot_id": snap_id,
        "include_path": inc,
        "requested_at": datetime.now(timezone.utc).isoformat(),
    }
    RESTORE_REQUEST_PATH.write_text(json.dumps(req_data), encoding="utf-8")

    proc = subprocess.run(
        ["sudo", "-n", str(ACTION_HELPER), "run-restore"],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    if proc.returncode != 0:
        try:
            RESTORE_REQUEST_PATH.unlink(missing_ok=True)
        except Exception:
            pass
        raise HTTPException(status_code=500, detail=err or out or "Failed to trigger staged restore.")

    with _action_lock:
        _action_state["last_action_at"] = datetime.now(timezone.utc).isoformat()
        _action_state["last_action_message"] = (
            "A staged restore is already running."
            if out == "already_running"
            else f"Staged restore started ({payload.source}:{snap_id[:8]}) -> /var/backups/restore-staging/"
        )
    if out == "already_running":
        return {"status": "already_running", "message": "A staged restore is already running."}
    return {
        "status": "started",
        "source": payload.source,
        "snapshot_id": snap_id,
        "message": f"Staged restore started ({payload.source}:{snap_id[:8]}) -> /var/backups/restore-staging/",
    }
