"""Synthetic demo dataset for Nexus Patrol (--demo / NEXUS_PATROL_DEMO=1).

Uses ONLY RFC 5737 documentation IPs (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
and RFC 2606 example domains (example.com) so screenshots and previews never expose
real infrastructure.
"""

from __future__ import annotations

import math
import time
from datetime import datetime, timedelta, timezone
from typing import Any


def demo_telemetry_points(window: str = "1h", max_points: int = 90) -> list[dict[str, Any]]:
    span_map = {"5m": 300, "15m": 900, "1h": 3600, "6h": 21600, "24h": 86400}
    span = span_map.get(window, 3600)
    now = int(time.time())
    count = min(max_points, 72)
    step = max(5, span // count)
    points: list[dict[str, Any]] = []
    for i in range(count):
        ts = now - (count - 1 - i) * step
        phase = i / 6.0
        cpu = round(26.0 + 11.0 * math.sin(phase) + 4.5 * math.cos(phase * 1.9), 1)
        mem = round(54.0 + 3.2 * math.sin(phase * 0.5), 1)
        load1 = round(max(0.35, 1.15 + 0.55 * math.sin(phase)), 2)
        rx_bps = round(1_850_000 + 950_000 * abs(math.sin(phase * 0.8)), 1)
        tx_bps = round(920_000 + 540_000 * abs(math.cos(phase * 0.7)), 1)
        points.append({
            "ts": ts,
            "cpu": max(4.0, min(95.0, cpu)),
            "mem": max(20.0, min(92.0, mem)),
            "load1": load1,
            "disk_pct": 42.4,
            "rx_bps": rx_bps,
            "tx_bps": tx_bps,
        })
    return points


def demo_vps_metrics() -> dict[str, Any]:
    now_iso = datetime.now(timezone.utc).isoformat()
    return {
        "hostname": "vps-prod-01.example.com",
        "os": "Linux 6.8.0-51-generic",
        "arch": "x86_64",
        "tailscale_ip": "100.64.0.10",
        "server_time": now_iso,
        "server_timezone": "UTC",
        "uptime_seconds": 38 * 86400 + 14 * 3600 + 22 * 60,
        "cpu": {
            "percent": 31.4,
            "per_core": [34.2, 28.5, 41.0, 22.8, 36.4, 29.1, 33.7, 25.5],
            "cores_logical": 8,
            "cores_physical": 4,
            "load_1m": 1.38,
            "load_5m": 1.24,
            "load_15m": 1.09,
        },
        "memory": {
            "total_bytes": 32 * 1024**3,
            "used_bytes": int(17.9 * 1024**3),
            "available_bytes": int(14.1 * 1024**3),
            "free_bytes": int(8.2 * 1024**3),
            "cached_bytes": int(5.9 * 1024**3),
            "percent": 55.9,
        },
        "swap": {
            "total_bytes": 4 * 1024**3,
            "used_bytes": int(0.32 * 1024**3),
            "free_bytes": int(3.68 * 1024**3),
            "percent": 8.0,
        },
        "network": {
            "bytes_recv": 842 * 1024**3,
            "bytes_sent": 519 * 1024**3,
            "rx_bps": 2_420_000.0,
            "tx_bps": 1_180_000.0,
        },
        "disks": [
            {
                "device": "/dev/sda1",
                "mountpoint": "/",
                "fstype": "ext4",
                "total_bytes": 400 * 1024**3,
                "used_bytes": int(169.6 * 1024**3),
                "free_bytes": int(230.4 * 1024**3),
                "percent": 42.4,
            }
        ],
        "history": demo_telemetry_points("5m", 30),
    }


def demo_services() -> list[dict[str, Any]]:
    return [
        {"unit": "nginx", "label": "Nginx Reverse Proxy", "category": "core", "active": True, "state": "active", "substate": "running"},
        {"unit": "docker", "label": "Docker Engine", "category": "core", "active": True, "state": "active", "substate": "running"},
        {"unit": "cron", "label": "Cron Scheduler", "category": "core", "active": True, "state": "active", "substate": "running"},
        {"unit": "redis-server", "label": "Redis", "category": "optional", "active": True, "state": "active", "substate": "running"},
        {"unit": "postgresql", "label": "PostgreSQL", "category": "optional", "active": True, "state": "active", "substate": "running"},
        {"unit": "crowdsec", "label": "CrowdSec IDS", "category": "security", "active": True, "state": "active", "substate": "running"},
        {"unit": "crowdsec-firewall-bouncer", "label": "CrowdSec Firewall Bouncer", "category": "security", "active": True, "state": "active", "substate": "running"},
    ]


def demo_containers() -> list[dict[str, Any]]:
    return [
        {"id": "a1b2c3d4e5f6", "name": "postgres-primary", "image": "postgres:16-alpine", "stack": "Database", "state": "running", "status": "Up 18 days (healthy)", "health": "healthy", "ports": "127.0.0.1:5432->5432/tcp"},
        {"id": "b2c3d4e5f6a1", "name": "redis-cache", "image": "redis:7-alpine", "stack": "Cache", "state": "running", "status": "Up 18 days (healthy)", "health": "healthy", "ports": "127.0.0.1:6379->6379/tcp"},
        {"id": "c3d4e5f6a1b2", "name": "traefik-edge", "image": "traefik:v3.2", "stack": "Ingress", "state": "running", "status": "Up 18 days (healthy)", "health": "healthy", "ports": "80/tcp, 443/tcp"},
        {"id": "d4e5f6a1b2c3", "name": "api-gateway", "image": "ghcr.io/example/api:2.4.1", "stack": "Other", "state": "running", "status": "Up 6 days (healthy)", "health": "healthy", "ports": "127.0.0.1:8000->8000/tcp"},
        {"id": "e5f6a1b2c3d4", "name": "worker-queue", "image": "ghcr.io/example/worker:2.4.1", "stack": "Other", "state": "running", "status": "Up 6 days (healthy)", "health": "healthy", "ports": ""},
    ]


def demo_processes() -> list[dict[str, Any]]:
    return [
        {"pid": 1420, "name": "postgres", "user": "postgres", "cpu_percent": 9.4, "memory_percent": 11.2, "memory_bytes": int(3.58 * 1024**3)},
        {"pid": 2104, "name": "dockerd", "user": "root", "cpu_percent": 5.8, "memory_percent": 6.4, "memory_bytes": int(2.05 * 1024**3)},
        {"pid": 3180, "name": "uvicorn", "user": "appuser", "cpu_percent": 4.2, "memory_percent": 4.1, "memory_bytes": int(1.31 * 1024**3)},
        {"pid": 982, "name": "nginx", "user": "www-data", "cpu_percent": 2.9, "memory_percent": 1.8, "memory_bytes": int(0.58 * 1024**3)},
        {"pid": 1190, "name": "crowdsec", "user": "root", "cpu_percent": 1.6, "memory_percent": 2.3, "memory_bytes": int(0.74 * 1024**3)},
        {"pid": 1304, "name": "redis-server", "user": "redis", "cpu_percent": 1.1, "memory_percent": 1.5, "memory_bytes": int(0.48 * 1024**3)},
    ]


def demo_local_archives() -> list[dict[str, Any]]:
    now = datetime.now(timezone.utc)
    return [
        {
            "id": "var-backups",
            "label": "System /var/backups",
            "path": "/var/backups",
            "exists": True,
            "file_count": 3,
            "total_bytes": int(1.42 * 1024**3),
            "files": [
                {"name": "pg-dump-daily.sql.gz", "size_bytes": int(0.68 * 1024**3), "mtime": (now - timedelta(hours=5)).isoformat()},
                {"name": "etc-snapshot.tar.zst", "size_bytes": int(0.42 * 1024**3), "mtime": (now - timedelta(days=1)).isoformat()},
                {"name": "nginx-configs.tar.gz", "size_bytes": int(0.32 * 1024**3), "mtime": (now - timedelta(days=2)).isoformat()},
            ],
        }
    ]


def demo_snapshot() -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    snaps = []
    short_ids = ["f7e2a91c", "d4b8103e", "9c15f47a", "7a62e0b9", "5e31c8d2", "3b90a4f6"]
    for i, sid in enumerate(short_ids):
        t = now - timedelta(days=i, hours=3)
        snaps.append({
            "short_id": sid,
            "id": f"{sid}4a9d2e7c1b80f356",
            "time": t.isoformat(),
            "hostname": "vps-prod-01",
            "paths": ["/home", "/opt", "/var/www", "/etc"],
            "tags": ["daily-auto" if i > 0 else "manual-local"],
        })

    hourly_24h = [
        {"hour": (now - timedelta(hours=23 - i)).strftime("%H:00"), "count": int(6 + (i * 5) % 19)}
        for i in range(24)
    ]
    daily_7d = [
        {"day": (now - timedelta(days=6 - i)).strftime("%b %d"), "count": int(95 + (i * 23) % 85)}
        for i in range(7)
    ]

    return {
        "generated_at": now_iso,
        "server_timezone": "UTC",
        "backup_config": {
            "schedule": "0 3 * * *",
            "local_repo": "/var/backups/restic",
            "gdrive_repo": "rclone:gdrive:restic",
            "gdrive_cap_bytes": 900 * 1024**3,
        },
        "local_restic": {
            "ok": True,
            "exists": True,
            "initialized": True,
            "repo": "/var/backups/restic",
            "snapshot_count": len(snaps),
            "size_bytes": int(28.4 * 1024**3),
            "latest_time": snaps[0]["time"],
            "latest_snapshot": snaps[0]["time"],
            "lock_count": 0,
            "snapshots": snaps,
        },
        "gdrive_restic": {
            "ok": True,
            "exists": True,
            "initialized": True,
            "remote_configured": True,
            "private_client_id": True,
            "repo": "rclone:gdrive:restic",
            "snapshot_count": len(snaps),
            "used_bytes": int(31.2 * 1024**3),
            "cap_bytes": 900 * 1024**3,
            "quota_total_bytes": 5 * 1024**4,
            "quota_free_bytes": int(4.82 * 1024**4),
            "quota_used_bytes": int(0.18 * 1024**4),
            "quota_other_bytes": int(0.15 * 1024**4),
            "object_count": 2847,
            "checked_at": (now - timedelta(minutes=8)).isoformat(),
            "latest_time": snaps[0]["time"],
            "latest_snapshot": snaps[0]["time"],
            "snapshots": snaps,
            "notices": [],
        },
        "backup_log": {
            "exists": True,
            "size_bytes": 48210,
            "updated_at": (now - timedelta(hours=6)).isoformat(),
            "status": "ok",
            "running": False,
            "last_started_at": (now - timedelta(hours=6, minutes=4)).strftime("%Y-%m-%d %H:%M:%S"),
            "last_completed_at": (now - timedelta(hours=6)).strftime("%Y-%m-%d %H:%M:%S"),
            "lines": [
                f"[{(now - timedelta(hours=6, minutes=4)).strftime('%Y-%m-%d %H:%M:%S')}] === Starting VPS backup (LOCAL + REMOTE) ===",
                f"[{(now - timedelta(hours=6, minutes=2)).strftime('%Y-%m-%d %H:%M:%S')}] processed 48210 files, 12.400 GiB in 01:42",
                f"[{(now - timedelta(hours=6, minutes=2)).strftime('%Y-%m-%d %H:%M:%S')}] Added to the repository: 142.8 MiB (58.3 MiB stored)",
                f"[{(now - timedelta(hours=6, minutes=2)).strftime('%Y-%m-%d %H:%M:%S')}] snapshot {snaps[0]['short_id']} saved",
                f"[{(now - timedelta(hours=6, minutes=1)).strftime('%Y-%m-%d %H:%M:%S')}] LOCAL backup finished.",
                f"[{(now - timedelta(hours=6)).strftime('%Y-%m-%d %H:%M:%S')}] GOOGLE DRIVE backup finished.",
                f"[{(now - timedelta(hours=6)).strftime('%Y-%m-%d %H:%M:%S')}] === VPS backup completed ===",
            ],
        },
        "restore_status": {
            "running": False,
            "staging_dir": "/var/backups/restore-staging",
            "staged": [
                {
                    "name": f"local-{snaps[0]['short_id']}-{(now - timedelta(hours=2)).strftime('%Y%m%d-%H%M%S')}",
                    "path": f"/var/backups/restore-staging/local-{snaps[0]['short_id']}-{(now - timedelta(hours=2)).strftime('%Y%m%d-%H%M%S')}",
                    "created_at": (now - timedelta(hours=2)).isoformat(),
                    "size_bytes": int(148 * 1024**2),
                },
            ],
            "log_lines": [
                f"[{(now - timedelta(hours=2)).strftime('%Y-%m-%d %H:%M:%S')}] === Starting STAGED RESTORE (local, snapshot={snaps[0]['short_id']}) ===",
                f"[{(now - timedelta(hours=2)).strftime('%Y-%m-%d %H:%M:%S')}] Include filter: /etc/nginx",
                f"[{(now - timedelta(hours=2)).strftime('%Y-%m-%d %H:%M:%S')}] STAGED RESTORE finished successfully (never overwrites live files).",
                f"[{(now - timedelta(hours=2)).strftime('%Y-%m-%d %H:%M:%S')}] === Staged restore completed ===",
            ],
        },
        "ssl_certs": [
            {"domain": "app.example.com", "issuer": "Let's Encrypt E5", "not_after": (now + timedelta(days=64)).isoformat(), "days_left": 64, "status": "ok"},
            {"domain": "api.example.com", "issuer": "Let's Encrypt E5", "not_after": (now + timedelta(days=52)).isoformat(), "days_left": 52, "status": "ok"},
        ],
        "crons": [
            {"source": "cron.d", "user": "root", "schedule": "0 3 * * *", "command": "/usr/local/sbin/vps-backup.sh", "next_run": (now + timedelta(hours=18)).isoformat()},
            {"source": "systemd-timer", "user": "root", "schedule": "*/5 * * * *", "command": "vps-dashboard-collect.service", "next_run": (now + timedelta(minutes=4)).isoformat()},
            {"source": "systemd-timer", "user": "root", "schedule": "0 */12 * * *", "command": "certbot.service", "next_run": (now + timedelta(hours=5)).isoformat()},
            {"source": "periodic", "user": "root", "schedule": "15 4 * * *", "command": "cscli hub update && cscli hub upgrade", "next_run": (now + timedelta(hours=19)).isoformat()},
        ],
        "security_threats": {
            "defense_controls": [
                {"name": "CrowdSec IDS", "active": True, "detail": "Engine + nftables firewall bouncer active"},
                {"name": "SSH Key-Only Auth", "active": True, "detail": "PasswordAuthentication no (ED25519 keys)"},
                {"name": "UFW Firewall", "active": True, "detail": "Default deny incoming; admin UI Tailnet-only"},
                {"name": "Off-Site Restic Vault", "active": True, "detail": "Encrypted daily snapshots + safe staged restore"},
            ],
            "crowdsec": {
                "installed": True,
                "active_ban_count": 4,
                "alert_count": 12,
                "hourly_24h": hourly_24h,
                "top_countries": [
                    {"country": "US", "count": 5},
                    {"country": "DE", "count": 4},
                    {"country": "NL", "count": 3},
                ],
                "active_bans": [
                    {"ip": "203.0.113.42", "scenario": "crowdsecurity/ssh-bf", "duration": "23h14m", "origin": "crowdsec", "country": "Example"},
                    {"ip": "198.51.100.77", "scenario": "crowdsecurity/http-probing", "duration": "3h48m", "origin": "crowdsec", "country": "Example"},
                    {"ip": "192.0.2.19", "scenario": "crowdsecurity/http-cve-2022-41082", "duration": "71h10m", "origin": "CAPI", "country": "Example"},
                    {"ip": "203.0.113.0/24", "scenario": "manual-subnet-ban", "duration": "167h02m", "origin": "cscli", "country": "Example"},
                ],
                "top_scenarios": [
                    {"scenario": "crowdsecurity/ssh-bf", "count": 7},
                    {"scenario": "crowdsecurity/http-probing", "count": 4},
                    {"scenario": "crowdsecurity/http-cve-2022-41082", "count": 1},
                ],
                "recent_alerts": [
                    {"time": (now - timedelta(minutes=18)).isoformat(), "ip": "203.0.113.42", "scenario": "crowdsecurity/ssh-bf", "events": 14},
                    {"time": (now - timedelta(minutes=47)).isoformat(), "ip": "198.51.100.77", "scenario": "crowdsecurity/http-probing", "events": 29},
                ],
            },
            "fail2ban": {
                "installed": True,
                "total_currently_banned": 1,
                "total_banned_ever": 38,
                "jails": [{"name": "sshd", "currently_banned": 1, "total_banned": 38}],
            },
            "ssh_auth": {
                "ssh_port": 22,
                "password_auth_disabled": True,
                "total_failed": 1142,
                "failed_last_24h": 184,
                "failed_last_7d": 1142,
                "hourly_24h": hourly_24h,
                "daily_7d": daily_7d,
                "distributed_campaigns": [
                    {
                        "prefix": "203.0.113.0/24",
                        "score": 86,
                        "verdict": "High — coordinated /24 brute-force",
                        "level": "high",
                        "unique_ips": 3,
                        "ips": ["203.0.113.14", "203.0.113.42", "203.0.113.88"],
                        "attempts": 67,
                        "usernames": ["root", "admin", "ubuntu"],
                        "window_minutes": 42,
                        "last_seen": (now - timedelta(minutes=12)).isoformat(),
                    }
                ],
                "cross_subnet_bursts": [],
                "recent_accepted": [{"time": (now - timedelta(hours=2)).isoformat(), "user": "ops", "ip": "100.64.0.21"}],
                "recent_failed": [
                    {"time": (now - timedelta(minutes=6)).isoformat(), "ip": "203.0.113.42", "user": "root", "category": "invalid-user"},
                    {"time": (now - timedelta(minutes=11)).isoformat(), "ip": "198.51.100.18", "user": "admin", "category": "auth-fail"},
                    {"time": (now - timedelta(minutes=19)).isoformat(), "ip": "192.0.2.91", "user": "ubuntu", "category": "auth-fail"},
                ],
            },
            "web_probes": {
                "total_detected": 9,
                "top_paths": [
                    {"path": "/.env", "count": 4},
                    {"path": "/wp-login.php", "count": 3},
                    {"path": "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "count": 2},
                ],
                "recent": [
                    {"time": (now - timedelta(minutes=24)).isoformat(), "ip": "198.51.100.77", "method": "GET", "path": "/.env", "status": 403},
                    {"time": (now - timedelta(minutes=52)).isoformat(), "ip": "192.0.2.19", "method": "POST", "path": "/wp-login.php", "status": 404},
                ],
            },
        },
        "system_updates": {
            "checked_at": now_iso,
            "total_upgradable": 3,
            "security_count": 2,
            "critical_stack_count": 2,
            "reboot_required": False,
            "packages": [
                {"name": "openssl", "current": "3.0.13-0ubuntu3.4", "candidate": "3.0.13-0ubuntu3.5", "security": True, "critical_stack": True},
                {"name": "nginx", "current": "1.24.0-2ubuntu7.1", "candidate": "1.24.0-2ubuntu7.2", "security": True, "critical_stack": True},
                {"name": "curl", "current": "8.5.0-2ubuntu10.5", "candidate": "8.5.0-2ubuntu10.6", "security": False, "critical_stack": False},
            ],
            "cisa_kev": [
                {"cve": "CVE-2024-3094", "vendor": "Example Advisory", "product": "Demo KEV Feed Entry", "date_added": "2026-12-15"},
            ],
            "ubuntu_usn": [
                {"id": "USN-7120-1", "title": "OpenSSL security update", "published": "2026-12-28", "link": "https://ubuntu.com/security/notices"},
            ],
        },
    }
