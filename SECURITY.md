# Security Policy

## Security Architecture

Nexus Patrol is engineered around **least privilege** and **zero public exposure by default**:

* **No `0.0.0.0` Binding:** `app/runner.py` explicitly rejects `0.0.0.0` and binds only to `127.0.0.1` and (if present) your Tailscale IPv4 address. If you place Nexus Patrol behind a reverse proxy, enforce strong authentication and TLS at the proxy layer.
* **Privilege Separation:** The FastAPI web server runs as an unprivileged user with `ProtectSystem=strict` and `PrivateTmp=true`. All privileged inspection and actions run in separate root `systemd` units invoked via fixed, allowlisted tokens in `/usr/local/sbin/vps-dashboard-action`.
* **Anti-Lockout Ban Guards:** Both the web API and `vps-crowdsec-ban` enforce strict IP/CIDR validation (`>= /24` IPv4, `>= /32` IPv6) and refuse to ban loopback, private LANs, Tailscale CGNAT (`100.64.0.0/10`), local host IPs, the active client IP, or IPs with recent accepted SSH logins.
* **Non-Destructive Restores:** `vps-restore-stage` validates snapshot IDs and include paths (rejecting path traversal `..` and control characters) and strictly extracts into `/var/backups/restore-staging/`.
* **Secrets Hygiene:** `.auth.json` (PBKDF2-HMAC-SHA256 hash + 256-bit session secret) is written with `0600` permissions and excluded via `.gitignore`.

## Reporting a Vulnerability

If you discover a security vulnerability in Nexus Patrol:

1. **Do not** open a public GitHub issue with exploit details.
2. Report it privately using GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) on this repository.
3. Include steps to reproduce, affected files/lines, and potential impact. We aim to acknowledge reports within 48 hours.
