"""Multi-bind Uvicorn launcher for Nexus VPS Dashboard.

Binds strictly to localhost (127.0.0.1) and the Tailscale IP (never 0.0.0.0),
so the dashboard is accessible on the machine and over Tailnet only.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys

import uvicorn


def detect_tailscale_ip() -> str | None:
    try:
        proc = subprocess.run(["tailscale", "ip", "-4"], capture_output=True, text=True, timeout=3, check=False)
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip().splitlines()[0].strip()
    except Exception:
        pass
    return None


def bind_socket(host: str, port: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(128)
    sock.setblocking(False)
    return sock


def main() -> int:
    port = int(os.environ.get("VPS_DASHBOARD_PORT", "8090"))
    extra_hosts = os.environ.get("VPS_DASHBOARD_BIND_HOSTS", "").strip()

    hosts = ["127.0.0.1"]
    if extra_hosts:
        for h in extra_hosts.split(","):
            h = h.strip()
            if h and h not in hosts and h != "0.0.0.0":
                hosts.append(h)
    else:
        ts_ip = detect_tailscale_ip()
        if ts_ip and ts_ip not in hosts:
            hosts.append(ts_ip)

    sockets: list[socket.socket] = []
    bound: list[str] = []
    for h in hosts:
        try:
            sockets.append(bind_socket(h, port))
            bound.append(f"http://{h}:{port}")
        except OSError as exc:
            print(f"[vps-dashboard] WARN: Could not bind {h}:{port}: {exc}", file=sys.stderr, flush=True)

    if not sockets:
        print("[vps-dashboard] ERROR: No sockets bound.", file=sys.stderr, flush=True)
        return 1

    print(f"[vps-dashboard] Listening on {', '.join(bound)}", flush=True)

    config = uvicorn.Config(
        "app.main:app",
        log_level="info",
        proxy_headers=False,
    )
    server = uvicorn.Server(config)
    try:
        server.run(sockets=sockets)
    finally:
        for s in sockets:
            try:
                s.close()
            except OSError:
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
