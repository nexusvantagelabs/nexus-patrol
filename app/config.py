"""Configuration loader and runtime host-IP detection for Nexus Patrol."""

from __future__ import annotations

import ipaddress
import json
import os
import subprocess
from functools import lru_cache
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = BASE_DIR / "config.json"

DEFAULT_CONFIG: dict[str, Any] = {
    "app_name": "Nexus Patrol",
    "port": 8090,
    "bind_hosts": [],
    "protected_ips": [],
    "services": [
        {"unit": "nginx", "label": "Nginx Reverse Proxy", "category": "core"},
        {"unit": "docker", "label": "Docker Engine", "category": "core"},
        {"unit": "cron", "label": "Cron Scheduler", "category": "core"},
        {"unit": "redis-server", "label": "Redis", "category": "optional"},
        {"unit": "postgresql", "label": "PostgreSQL", "category": "optional"},
        {"unit": "crowdsec", "label": "CrowdSec IDS", "category": "security"},
        {"unit": "crowdsec-firewall-bouncer", "label": "CrowdSec Firewall Bouncer", "category": "security"},
    ],
    "docker_stacks": [
        {"match": "postgres", "label": "Database"},
        {"match": "redis", "label": "Cache"},
        {"match": "traefik", "label": "Ingress"},
    ],
    "local_backup_dirs": [
        {"id": "var-backups", "label": "System /var/backups", "path": "/var/backups"},
    ],
    "backup": {
        "local_repo": "/var/backups/restic",
        "remote_repo": "rclone:gdrive:restic",
        "remote_root": "gdrive:",
        "remote_cap_gib": 900,
        "excludes_file": "/etc/restic/excludes.txt",
        "paths": [
            "/home",
            "/opt",
            "/var/www",
            "/usr/local",
            "/etc",
            "/root",
            "/var/lib/docker/volumes",
        ],
    },
    "notifications": {
        "whatsapp_bin": "",
        "telegram_bin": "",
    },
}


def load_config() -> dict[str, Any]:
    """Load config.json (or NEXUS_PATROL_CONFIG) merged over safe defaults."""
    cfg_path = Path(os.environ.get("NEXUS_PATROL_CONFIG", str(DEFAULT_CONFIG_PATH)))
    merged = json.loads(json.dumps(DEFAULT_CONFIG))
    if cfg_path.exists():
        try:
            user_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(user_cfg, dict):
                for k, v in user_cfg.items():
                    if isinstance(v, dict) and isinstance(merged.get(k), dict):
                        merged[k].update(v)
                    else:
                        merged[k] = v
        except Exception:
            pass
    return merged


@lru_cache(maxsize=1)
def detect_host_ips() -> tuple[str, ...]:
    """Detect all local interface IPv4/IPv6 addresses so the host cannot ban itself."""
    ips: set[str] = set()
    try:
        proc = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=3, check=False)
        if proc.returncode == 0 and proc.stdout.strip():
            for iface in json.loads(proc.stdout):
                for info in iface.get("addr_info") or []:
                    local = str(info.get("local") or "").strip()
                    if local:
                        ips.add(local)
    except Exception:
        pass
    return tuple(sorted(ips))


def get_protected_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Return anti-lockout protected networks (private, Tailscale, host IPs, config)."""
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("100.64.0.0/10"),  # Tailscale CGNAT
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("fc00::/7"),
        ipaddress.ip_network("fe80::/10"),
    ]
    cfg = load_config()
    extra_entries: list[str] = list(detect_host_ips())
    extra_entries.extend(str(x).strip() for x in (cfg.get("protected_ips") or []) if str(x).strip())
    env_extra = os.environ.get("NEXUS_PATROL_PROTECTED_IPS", "").strip()
    if env_extra:
        extra_entries.extend(x.strip() for x in env_extra.split(",") if x.strip())

    for entry in extra_entries:
        try:
            if "/" in entry:
                nets.append(ipaddress.ip_network(entry, strict=False))
            else:
                addr = ipaddress.ip_address(entry)
                suffix = "/32" if addr.version == 4 else "/128"
                nets.append(ipaddress.ip_network(f"{addr}{suffix}", strict=False))
        except ValueError:
            continue
    return nets


def get_monitored_services() -> list[tuple[str, str, str]]:
    cfg = load_config()
    items: list[tuple[str, str, str]] = []
    for entry in cfg.get("services") or []:
        if isinstance(entry, dict) and entry.get("unit"):
            items.append((
                str(entry["unit"]),
                str(entry.get("label") or entry["unit"]),
                str(entry.get("category") or "optional"),
            ))
    return items


def get_docker_stacks() -> list[tuple[str, str]]:
    cfg = load_config()
    items: list[tuple[str, str]] = []
    for entry in cfg.get("docker_stacks") or []:
        if isinstance(entry, dict) and entry.get("match") and entry.get("label"):
            items.append((str(entry["match"]).lower(), str(entry["label"])))
    return items


def get_local_backup_dirs() -> list[tuple[str, str, Path]]:
    cfg = load_config()
    items: list[tuple[str, str, Path]] = []
    for entry in cfg.get("local_backup_dirs") or []:
        if isinstance(entry, dict) and entry.get("path"):
            items.append((
                str(entry.get("id") or "backup"),
                str(entry.get("label") or entry["path"]),
                Path(str(entry["path"])),
            ))
    return items


def get_whatsapp_bin() -> str:
    env_val = os.environ.get("NEXUS_PATROL_WHATSAPP_BIN", "").strip()
    if env_val:
        return env_val
    cfg = load_config()
    return str((cfg.get("notifications") or {}).get("whatsapp_bin") or "").strip()


def get_telegram_bin() -> str:
    env_val = os.environ.get("NEXUS_PATROL_TELEGRAM_BIN", "").strip()
    if env_val:
        return env_val
    cfg = load_config()
    return str((cfg.get("notifications") or {}).get("telegram_bin") or "").strip()
