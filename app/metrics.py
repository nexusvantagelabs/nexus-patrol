"""Live host metrics, persistent SQLite 24h telemetry, Docker/systemd checks, and analytics helpers."""

from __future__ import annotations

import os
import platform
import re
import socket
import sqlite3
import subprocess
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from .config import get_docker_stacks, get_local_backup_dirs, get_monitored_services
from .cron_utils import normalize_schedule, parse_field

KEY_SYSTEMD_SERVICES = get_monitored_services()

LOCAL_BACKUP_DIRS = get_local_backup_dirs()

ARCHIVE_EXTENSIONS = (".tar.gz", ".tgz", ".tar.zst", ".tar.xz", ".tar", ".zip", ".gz", ".sql", ".bak")

BASE_DIR = Path(__file__).resolve().parent.parent
TELEMETRY_DB_PATH = BASE_DIR / "data" / "telemetry.db"


class MetricsHistory:
    """Hybrid in-memory (5s) + persistent SQLite (48h) telemetry store."""

    def __init__(self, maxlen: int = 90, db_path: Path = TELEMETRY_DB_PATH) -> None:
        self._lock = threading.Lock()
        self.samples: deque[dict[str, Any]] = deque(maxlen=maxlen)
        self._db_path = db_path
        self._prev_net: tuple[float, int, int] | None = None
        self._prev_net_rate: dict[str, float] = {"rx_bps": 0.0, "tx_bps": 0.0}
        self._last_persist_ts: float = 0.0
        self._last_prune_ts: float = 0.0
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        psutil.cpu_percent(interval=None)
        self._init_db()

    def _init_db(self) -> None:
        try:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(self._db_path, timeout=5) as conn:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS telemetry (
                        ts INTEGER PRIMARY KEY,
                        cpu REAL NOT NULL,
                        mem REAL NOT NULL,
                        load1 REAL NOT NULL,
                        disk_pct REAL NOT NULL,
                        rx_bps REAL NOT NULL,
                        tx_bps REAL NOT NULL
                    )
                    """
                )
                conn.commit()
        except Exception:
            pass

    def start(self, interval: float = 5.0) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        psutil.cpu_percent(interval=0.25)
        self.sample(force_persist=True)
        self._thread = threading.Thread(target=self._loop, args=(interval,), daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _loop(self, interval: float) -> None:
        while not self._stop_event.wait(interval):
            try:
                self.sample()
            except Exception:
                pass

    def sample(self, force_persist: bool = False) -> dict[str, Any]:
        now = time.time()
        cpu = round(psutil.cpu_percent(interval=None), 1)
        mem = psutil.virtual_memory()
        load1 = round(os.getloadavg()[0], 2)
        try:
            disk_pct = round(psutil.disk_usage("/").percent, 1)
        except OSError:
            disk_pct = 0.0
        net = psutil.net_io_counters()
        rx_bps = 0.0
        tx_bps = 0.0
        if self._prev_net is not None:
            prev_t, prev_rx, prev_tx = self._prev_net
            dt = max(0.1, now - prev_t)
            rx_bps = max(0.0, (net.bytes_recv - prev_rx) / dt)
            tx_bps = max(0.0, (net.bytes_sent - prev_tx) / dt)
        self._prev_net = (now, net.bytes_recv, net.bytes_sent)
        self._prev_net_rate = {"rx_bps": round(rx_bps, 1), "tx_bps": round(tx_bps, 1)}

        ts_ms = int(now * 1000)
        point = {
            "ts": ts_ms,
            "cpu": cpu,
            "mem": round(mem.percent, 1),
            "load1": load1,
            "disk_pct": disk_pct,
            "rx_bps": round(rx_bps, 1),
            "tx_bps": round(tx_bps, 1),
        }
        with self._lock:
            self.samples.append(point)

        # Persist every 15 seconds (24h = 5,760 rows, tiny footprint)
        if force_persist or (now - self._last_persist_ts >= 15.0):
            self._last_persist_ts = now
            self._persist_point(point, now)

        return point

    def _persist_point(self, pt: dict[str, Any], now: float) -> None:
        try:
            with sqlite3.connect(self._db_path, timeout=3) as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO telemetry (ts, cpu, mem, load1, disk_pct, rx_bps, tx_bps) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (pt["ts"], pt["cpu"], pt["mem"], pt["load1"], pt["disk_pct"], pt["rx_bps"], pt["tx_bps"]),
                )
                if now - self._last_prune_ts >= 3600:
                    cutoff = int((now - 48 * 3600) * 1000)
                    conn.execute("DELETE FROM telemetry WHERE ts < ?", (cutoff,))
                    self._last_prune_ts = now
                conn.commit()
        except Exception:
            pass

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self.samples)

    def query_window(self, window: str = "1h", max_points: int = 120) -> list[dict[str, Any]]:
        if window == "5m":
            return self.snapshot()

        window_seconds = {
            "15m": 900,
            "1h": 3600,
            "6h": 6 * 3600,
            "24h": 24 * 3600,
        }.get(window, 3600)

        since_ms = int((time.time() - window_seconds) * 1000)
        rows: list[dict[str, Any]] = []
        try:
            with sqlite3.connect(self._db_path, timeout=3) as conn:
                cur = conn.execute(
                    "SELECT ts, cpu, mem, load1, disk_pct, rx_bps, tx_bps FROM telemetry WHERE ts >= ? ORDER BY ts ASC",
                    (since_ms,),
                )
                for ts, cpu, mem, load1, disk_pct, rx_bps, tx_bps in cur.fetchall():
                    rows.append({
                        "ts": ts,
                        "cpu": cpu,
                        "mem": mem,
                        "load1": load1,
                        "disk_pct": disk_pct,
                        "rx_bps": rx_bps,
                        "tx_bps": tx_bps,
                    })
        except Exception:
            pass

        if len(rows) < 2:
            return self.snapshot()

        if len(rows) <= max_points:
            return rows

        # Bucket-average down to max_points for smooth rendering
        bucket_size = len(rows) / max_points
        downsampled: list[dict[str, Any]] = []
        for i in range(max_points):
            start = int(i * bucket_size)
            end = max(start + 1, int((i + 1) * bucket_size))
            chunk = rows[start:end]
            n = len(chunk)
            downsampled.append({
                "ts": chunk[-1]["ts"],
                "cpu": round(sum(p["cpu"] for p in chunk) / n, 1),
                "mem": round(sum(p["mem"] for p in chunk) / n, 1),
                "load1": round(sum(p["load1"] for p in chunk) / n, 2),
                "disk_pct": round(sum(p["disk_pct"] for p in chunk) / n, 1),
                "rx_bps": round(sum(p["rx_bps"] for p in chunk) / n, 1),
                "tx_bps": round(sum(p["tx_bps"] for p in chunk) / n, 1),
            })
        return downsampled

    def net_rates(self) -> dict[str, float]:
        with self._lock:
            return dict(self._prev_net_rate)


def _run_cmd(cmd: list[str], timeout: int = 8) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.returncode, proc.stdout
    except Exception:
        return 1, ""


def get_tailscale_ip() -> str | None:
    rc, out = _run_cmd(["tailscale", "ip", "-4"], timeout=3)
    if rc == 0 and out.strip():
        return out.strip().splitlines()[0].strip()
    return None


def get_disks() -> list[dict[str, Any]]:
    disks: list[dict[str, Any]] = []
    seen_devices: set[str] = set()
    skip_fs = {"squashfs", "tmpfs", "devtmpfs", "overlay", "proc", "sysfs", "cgroup2", "nsfs", "tracefs"}
    for part in psutil.disk_partitions(all=False):
        if part.fstype in skip_fs:
            continue
        if part.mountpoint.startswith("/snap"):
            continue
        if part.device in seen_devices and part.mountpoint != "/":
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except OSError:
            continue
        seen_devices.add(part.device)
        disks.append({
            "device": part.device,
            "mountpoint": part.mountpoint,
            "fstype": part.fstype,
            "total_bytes": usage.total,
            "used_bytes": usage.used,
            "free_bytes": usage.free,
            "percent": round(usage.percent, 1),
        })
    return disks


def get_top_processes(limit: int = 12) -> list[dict[str, Any]]:
    procs: list[dict[str, Any]] = []
    for p in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_percent", "memory_info", "status"]):
        try:
            info = p.info
            mem_rss = info["memory_info"].rss if info.get("memory_info") else 0
            procs.append({
                "pid": info["pid"],
                "name": info.get("name") or "",
                "user": info.get("username") or "",
                "cpu_percent": round(info.get("cpu_percent") or 0.0, 1),
                "mem_percent": round(info.get("memory_percent") or 0.0, 1),
                "mem_rss_bytes": mem_rss,
                "status": info.get("status") or "",
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    procs.sort(key=lambda x: (x["mem_rss_bytes"], x["cpu_percent"]), reverse=True)
    return procs[:limit]


def get_systemd_services() -> list[dict[str, Any]]:
    units = [u for u, _, _ in KEY_SYSTEMD_SERVICES]
    rc, out = _run_cmd(["systemctl", "is-active", *units], timeout=5)
    states = out.splitlines() if out else []
    services: list[dict[str, Any]] = []
    for idx, (unit, label, tier) in enumerate(KEY_SYSTEMD_SERVICES):
        state = states[idx].strip() if idx < len(states) else "unknown"
        services.append({
            "unit": unit,
            "label": label,
            "tier": tier,
            "state": state,
            "active": state == "active",
        })
    return services


def get_docker_containers() -> list[dict[str, Any]]:
    fmt = "{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}"
    rc, out = _run_cmd(["docker", "ps", "-a", "--format", fmt], timeout=8)
    if rc != 0:
        return []
    containers: list[dict[str, Any]] = []
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = line.split("|", 5)
        if len(parts) < 5:
            continue
        cid, name, image, state, status = parts[:5]
        ports = parts[5] if len(parts) > 5 else ""
        lower_name = name.lower()
        stack = "Other"
        for needle, label in get_docker_stacks():
            if needle in lower_name:
                stack = label
                break
        health = "none"
        if "(healthy)" in status:
            health = "healthy"
        elif "(unhealthy)" in status:
            health = "unhealthy"
        elif "(health: starting)" in status:
            health = "starting"
        containers.append({
            "id": cid,
            "name": name,
            "image": image,
            "stack": stack,
            "state": state,
            "status": status,
            "health": health,
            "ports": ports,
        })
    containers.sort(key=lambda c: (c["stack"], c["name"]))
    return containers


def get_vps_metrics(history: MetricsHistory) -> dict[str, Any]:
    boot_ts = psutil.boot_time()
    uptime_seconds = int(max(0, time.time() - boot_ts))
    per_cpu = [round(x, 1) for x in psutil.cpu_percent(interval=None, percpu=True)]
    cpu_total = round(sum(per_cpu) / len(per_cpu), 1) if per_cpu else round(psutil.cpu_percent(interval=None), 1)
    load1, load5, load15 = os.getloadavg()
    mem = psutil.virtual_memory()
    swap = psutil.swap_memory()
    net = psutil.net_io_counters()
    rates = history.net_rates()

    return {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "arch": platform.machine(),
        "tailscale_ip": get_tailscale_ip(),
        "server_time": datetime.now().astimezone().isoformat(),
        "server_timezone": datetime.now().astimezone().tzname() or "UTC",
        "uptime_seconds": uptime_seconds,
        "cpu": {
            "percent": cpu_total,
            "per_core": per_cpu,
            "cores_logical": psutil.cpu_count(logical=True) or 1,
            "cores_physical": psutil.cpu_count(logical=False) or 1,
            "load_1m": round(load1, 2),
            "load_5m": round(load5, 2),
            "load_15m": round(load15, 2),
        },
        "memory": {
            "total_bytes": mem.total,
            "used_bytes": mem.total - mem.available,
            "available_bytes": mem.available,
            "free_bytes": mem.free,
            "cached_bytes": getattr(mem, "cached", 0),
            "percent": round(mem.percent, 1),
        },
        "swap": {
            "total_bytes": swap.total,
            "used_bytes": swap.used,
            "free_bytes": swap.free,
            "percent": round(swap.percent, 1),
        },
        "network": {
            "bytes_sent": net.bytes_sent,
            "bytes_recv": net.bytes_recv,
            "rx_bps": rates["rx_bps"],
            "tx_bps": rates["tx_bps"],
        },
        "disks": get_disks(),
        "history": history.snapshot(),
    }


def scan_local_backup_dirs(max_files_per_dir: int = 30) -> list[dict[str, Any]]:
    groups: list[dict[str, Any]] = []
    for gid, label, path in LOCAL_BACKUP_DIRS:
        entry: dict[str, Any] = {
            "id": gid,
            "label": label,
            "path": str(path),
            "exists": path.exists(),
            "file_count": 0,
            "total_bytes": 0,
            "latest_mtime": None,
            "latest_file": None,
            "files": [],
        }
        if not path.exists() or not path.is_dir():
            groups.append(entry)
            continue

        file_records: list[dict[str, Any]] = []
        total_bytes = 0
        try:
            for item in path.iterdir():
                if not item.is_file():
                    continue
                if gid == "var-backups" and not item.name.endswith(ARCHIVE_EXTENSIONS):
                    if ".tar." not in item.name and not item.name.endswith(".0"):
                        continue
                try:
                    st = item.stat()
                except OSError:
                    continue
                total_bytes += st.st_size
                file_records.append({
                    "name": item.name,
                    "size_bytes": st.st_size,
                    "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                    "mtime_ts": st.st_mtime,
                })
        except PermissionError:
            entry["error"] = "Permission denied"

        file_records.sort(key=lambda f: f["mtime_ts"], reverse=True)
        entry["file_count"] = len(file_records)
        entry["total_bytes"] = total_bytes
        if file_records:
            entry["latest_mtime"] = file_records[0]["mtime"]
            entry["latest_file"] = file_records[0]["name"]
        entry["files"] = [
            {k: v for k, v in f.items() if k != "mtime_ts"}
            for f in file_records[:max_files_per_dir]
        ]
        groups.append(entry)
    return groups


def _to_gib(val_str: str, unit: str) -> float:
    v = float(val_str)
    u = unit.lower()
    if u in ("b", "bytes"):
        return v / (1024 ** 3)
    if u in ("kib", "kb"):
        return v / (1024 ** 2)
    if u in ("mib", "mb"):
        return v / 1024.0
    if u in ("gib", "gb"):
        return v
    if u in ("tib", "tb"):
        return v * 1024.0
    return v


def _parse_duration_sec(dur: str) -> int:
    parts = [int(x) for x in dur.split(":") if x.isdigit()]
    if len(parts) == 3:
        return parts[0] * 3600 + parts[1] * 60 + parts[2]
    if len(parts) == 2:
        return parts[0] * 60 + parts[1]
    return parts[0] if parts else 0


def parse_backup_runs(log_lines: list[str]) -> list[dict[str, Any]]:
    """Extract structured run metrics (mode, compression, duration, snapshot) from backup log lines."""
    runs: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    active_target: str = "all"

    ts_re = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]\s*(.*)$")
    added_re = re.compile(r"Added to the repository:\s*([\d.]+)\s*(\w+)\s*\(([\d.]+)\s*(\w+)\s+stored\)")
    proc_re = re.compile(r"processed\s+(\d+)\s+files,\s*([\d.]+)\s*(\w+)\s+in\s+([\d:]+)")
    snap_re = re.compile(r"snapshot\s+([a-f0-9]{8,64})\s+saved")

    def start_subrun(ts: str, target: str) -> dict[str, Any]:
        return {
            "started_at": ts,
            "completed_at": None,
            "target": target,
            "files": None,
            "raw_gib": None,
            "added_gib": None,
            "stored_gib": None,
            "duration": None,
            "duration_sec": None,
            "snapshot_id": None,
            "status": "running",
        }

    for ln in log_lines:
        m = ts_re.match(ln)
        ts = m.group(1) if m else None
        msg = m.group(2) if m else ln

        if "Running LOCAL backup" in msg:
            active_target = "local"
            cur = start_subrun(ts or "", "local")
            runs.append(cur)
        elif "Running GOOGLE DRIVE backup" in msg:
            active_target = "gdrive"
            cur = start_subrun(ts or "", "gdrive")
            runs.append(cur)
        elif cur is not None:
            ma = added_re.search(msg)
            if ma:
                cur["added_gib"] = round(_to_gib(ma.group(1), ma.group(2)), 3)
                cur["stored_gib"] = round(_to_gib(ma.group(3), ma.group(4)), 3)
            mp = proc_re.search(msg)
            if mp:
                cur["files"] = int(mp.group(1))
                cur["raw_gib"] = round(_to_gib(mp.group(2), mp.group(3)), 3)
                cur["duration"] = mp.group(4)
                cur["duration_sec"] = _parse_duration_sec(mp.group(4))
            ms = snap_re.search(msg)
            if ms:
                cur["snapshot_id"] = ms.group(1)[:8]
            if "LOCAL backup finished." in msg and active_target == "local":
                cur["completed_at"] = ts
                cur["status"] = "ok"
                cur = None
            elif "GOOGLE DRIVE backup finished." in msg and active_target == "gdrive":
                cur["completed_at"] = ts
                cur["status"] = "ok"
                cur = None
            elif "WARNING:" in msg and "Skipping upload" in msg:
                cur["status"] = "warning"
                cur = None

    runs.reverse()
    return runs[:20]


def compute_cron_hourly_distribution(jobs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build a 24-hour firing heatmap (0..23) for cron jobs + highlight notable milestones."""
    hours = [{"hour": h, "count": 0, "user": 0, "system": 0, "highlights": []} for h in range(24)]
    for job in jobs:
        if job.get("source") == "systemd-timer":
            continue
        sched = normalize_schedule(job.get("schedule") or "")
        parts = sched.split()
        if len(parts) != 5:
            continue
        try:
            hrs = parse_field(parts[1], 0, 23)
            mins = parse_field(parts[0], 0, 59)
        except Exception:
            continue
        is_user = job.get("source") == "user"
        cmd = job.get("command") or ""
        label = None
        if "vps-backup" in cmd:
            label = "VPS Backup (Local + GDrive)"
        elif "purge_trash" in cmd:
            label = "Sandbox Trash Purge"
        elif "snapshot.py" in cmd:
            label = "Sandbox Snapshot"
        elif "cron.daily" in cmd:
            label = "OS Daily Maintenance"
        elif "certbot" in cmd:
            label = "SSL Renewal Check"

        for h in hrs:
            hours[h]["count"] += max(1, min(len(mins), 6))
            if is_user:
                hours[h]["user"] += 1
            else:
                hours[h]["system"] += 1
            if label and label not in hours[h]["highlights"]:
                hours[h]["highlights"].append(label)
    return hours


def compute_health_score(
    vps: dict[str, Any],
    snap: dict[str, Any],
    containers: list[dict[str, Any]],
    services: list[dict[str, Any]],
    snap_available: bool,
    snap_age: int | None,
) -> dict[str, Any]:
    """Transparent 100-point operational readiness score across 6 auditable pillars."""
    pillars: list[dict[str, Any]] = []

    # 1. Compute & Memory (20 pts)
    cpu_p = vps["cpu"]["percent"]
    mem_p = vps["memory"]["percent"]
    comp_score = 20
    if cpu_p > 85:
        comp_score -= 8
    elif cpu_p > 70:
        comp_score -= 4
    if mem_p > 90:
        comp_score -= 8
    elif mem_p > 80:
        comp_score -= 4
    pillars.append({
        "id": "compute",
        "label": "Compute & Memory",
        "score": max(0, comp_score),
        "max": 20,
        "status": "ok" if comp_score >= 16 else "warning" if comp_score >= 10 else "critical",
        "detail": f"CPU {cpu_p:.0f}% · RAM {mem_p:.0f}%",
    })

    # 2. Storage Headroom (15 pts)
    root_disk = next((d for d in vps.get("disks", []) if d["mountpoint"] == "/"), None)
    disk_p = root_disk["percent"] if root_disk else 0
    disk_score = 15 if disk_p < 75 else 10 if disk_p < 85 else 5 if disk_p < 92 else 0
    pillars.append({
        "id": "storage",
        "label": "Disk Headroom",
        "score": disk_score,
        "max": 15,
        "status": "ok" if disk_score >= 12 else "warning" if disk_score >= 8 else "critical",
        "detail": f"{disk_p:.1f}% used on /",
    })

    # 3. Services & Containers (20 pts)
    unhealthy = sum(1 for c in containers if c["health"] == "unhealthy")
    stopped = sum(1 for c in containers if c["state"] != "running")
    down_core = sum(1 for s in services if s.get("tier") in ("core", "security") and not s["active"])
    svc_score = 20 - min(12, unhealthy * 4 + stopped * 3) - min(8, down_core * 4)
    pillars.append({
        "id": "fleet",
        "label": "Fleet & Services",
        "score": max(0, svc_score),
        "max": 20,
        "status": "ok" if svc_score >= 18 else "warning" if svc_score >= 12 else "critical",
        "detail": f"{len(containers) - stopped}/{len(containers)} containers · {down_core} core down",
    })

    # 4. Local Backup Vault (15 pts)
    lr = snap.get("local_restic") or {}
    loc_snaps = lr.get("snapshot_count") or 0
    loc_score = 15 if (lr.get("initialized") and loc_snaps > 0 and not lr.get("error")) else 7 if lr.get("initialized") else 0
    pillars.append({
        "id": "local_vault",
        "label": "Local Vault",
        "score": loc_score,
        "max": 15,
        "status": "ok" if loc_score == 15 else "warning" if loc_score > 0 else "critical",
        "detail": f"{loc_snaps} snapshot(s) · {'OK' if not lr.get('error') else 'Error'}",
    })

    # 5. Off-Site Google Drive Vault (20 pts)
    gd = snap.get("gdrive_restic") or {}
    gd_snaps = gd.get("snapshot_count") or 0
    gd_cap = gd.get("cap_bytes") or (900 * 1024 ** 3)
    gd_used = gd.get("used_bytes") or 0
    gd_score = 0
    if gd.get("remote_configured") and not gd.get("error"):
        gd_score += 5
        if gd_snaps > 0:
            gd_score += 10
        if gd.get("private_client_id"):
            gd_score += 5
        if gd_cap > 0 and gd_used >= gd_cap:
            gd_score = max(0, gd_score - 10)
    pillars.append({
        "id": "cloud_vault",
        "label": "Off-Site Vault",
        "score": gd_score,
        "max": 20,
        "status": "ok" if gd_score >= 18 else "warning" if gd_score >= 10 else "critical",
        "detail": f"{gd_snaps} snapshot(s) · {'Private OAuth' if gd.get('private_client_id') else 'Shared client'}",
    })

    # 6. SSL & Collector Freshness (10 pts)
    certs = snap.get("ssl_certs") or []
    min_days = min((c["days_left"] for c in certs if c.get("days_left") is not None), default=None)
    sec_score = 10
    if not snap_available or (snap_age is not None and snap_age > 1200):
        sec_score -= 4
    if min_days is not None:
        if min_days < 7:
            sec_score -= 6
        elif min_days < 21:
            sec_score -= 3
    pillars.append({
        "id": "security",
        "label": "SSL & Telemetry",
        "score": max(0, sec_score),
        "max": 10,
        "status": "ok" if sec_score >= 8 else "warning" if sec_score >= 5 else "critical",
        "detail": f"Min SSL {min_days}d" if min_days is not None else "No certs detected",
    })

    total = sum(p["score"] for p in pillars)
    grade = "Optimal" if total >= 90 else "Nominal" if total >= 75 else "Attention" if total >= 55 else "Degraded"
    return {
        "score": total,
        "max": 100,
        "grade": grade,
        "pillars": pillars,
    }
