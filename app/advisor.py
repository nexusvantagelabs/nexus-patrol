"""Plain-English operational & security advisor for alerts, threats, and package updates."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any


def enrich_alert_advice(alert: dict[str, Any], snap: dict[str, Any] | None = None) -> dict[str, Any]:
    """Attach plain-English action guidance (description, pros, cons, risk) to an alert."""
    out = dict(alert)
    title = (alert.get("title") or "").lower()
    sec = (snap or {}).get("security_threats") or {}
    ssh = sec.get("ssh_auth") or {}
    controls = {c.get("id"): bool(c.get("active")) for c in (sec.get("defense_controls") or [])}
    pw_disabled = bool(ssh.get("password_auth_disabled"))
    ssh_port = ssh.get("ssh_port") or "22"
    cs_active = controls.get("crowdsec", True)
    f2b_active = controls.get("fail2ban", True)

    if "crowdsec actively blocking" in title:
        out["advice"] = {
            "action": "No emergency action needed — CrowdSec already blocked these IPs. Review the Threat & Intrusion tab weekly and keep CrowdSec updated.",
            "meaning": "Automated internet bots scanned your server for open proxies, hidden files, or old exploits. CrowdSec detected them and automatically dropped their traffic at the firewall.",
            "pros": "Blocks attackers automatically before they reach your web apps or SSH, with zero manual work.",
            "cons": "Rarely, an overly aggressive scanner or shared VPN IP could be temporarily blocked for a few hours (auto-expires).",
            "risk_if_ignored": "Low right now since they are already banned — however, if you let CrowdSec signatures get outdated, newer exploit scanners could slip past.",
            "jump_tab": "threats",
            "jump_label": "Inspect Threats",
        }
    elif "fail2ban currently blocking" in title:
        out["advice"] = {
            "action": "Verify the blocked IPs aren't your own office/home IP; otherwise let Fail2Ban keep them banned.",
            "meaning": "Someone repeatedly guessed wrong passwords on SSH or XRDP, so Fail2Ban automatically jailed their IP.",
            "pros": "Stops brute-force password guessing dead in its tracks.",
            "cons": "If you mistype your own password repeatedly from a new IP, you could temporarily lock yourself out (Tailscale access remains unaffected).",
            "risk_if_ignored": "Low while Fail2Ban is active, unless weak password authentication is left enabled.",
            "jump_tab": "threats",
            "jump_label": "Check Jails",
        }
    elif "ssh brute-force" in title:
        if pw_disabled and cs_active and f2b_active:
            out["advice"] = {
                "action": f"No config change needed — SSH is already key-only (PasswordAuthentication no) on port {ssh_port}, and both CrowdSec & Fail2Ban are active. Keep reviewing high-score distributed clusters only if they escalate.",
                "meaning": "The persistent 90-day SQLite ledger records bots probing invalid usernames and historical password attempts from before password auth was disabled.",
                "pros": "Key-only SSH makes password brute-forcing ineffective while CrowdSec + Fail2Ban automatically drop repeat scanners.",
                "cons": "Noisy bot counts remain in the 90-day historical ledger even after password auth is turned off.",
                "risk_if_ignored": "Low — password logins are already blocked. Only keep an eye on your SSH private key safety and CrowdSec/Fail2Ban staying active.",
                "jump_tab": "threats",
                "jump_label": "Review SSH Activity",
            }
        else:
            missing = []
            if not pw_disabled:
                missing.append("disable SSH password logins (PasswordAuthentication no)")
            if not cs_active:
                missing.append("enable CrowdSec")
            if not f2b_active:
                missing.append("enable Fail2Ban")
            out["advice"] = {
                "action": f"Recommended: {', and '.join(missing)}.",
                "meaning": "Bots are trying common usernames (root, admin, ubuntu) and passwords against your SSH port.",
                "pros": "Disabling SSH password logins makes brute-force attacks 100% ineffective.",
                "cons": "You must keep a safe backup of your SSH private key (or Tailscale SSH access) so you don't lock yourself out.",
                "risk_if_ignored": "High if any account has a weak password — attackers could gain shell access, install cryptominers, or encrypt your server.",
                "jump_tab": "threats",
                "jump_label": "Review SSH Activity",
            }
    elif "web exploit/scanner probes" in title:
        out["advice"] = {
            "action": "Verify your Nginx sites don't expose /.env, .git, or unused admin scripts, and keep PHP/Nginx patched.",
            "meaning": "Internet bots are testing common vulnerable URLs (like /wp-admin/install.php or /cgi-bin) hoping to find unpatched software.",
            "pros": "Checking probed paths confirms your server returns 404/403/301 instead of leaking secrets or running exploits.",
            "cons": "Reviewing probe logs takes a minute and shows noisy automated bot traffic that happens to every public IP.",
            "risk_if_ignored": "Medium — harmless against paths you don't run, but dangerous if a real app (like PHP or WordPress) is left unpatched.",
            "jump_tab": "threats",
            "jump_label": "View Web Probes",
        }
    elif "priority stack package" in title or "security package update" in title:
        out["advice"] = {
            "action": "Open Security Updates, review the packages, and click 'Run Safe Update Now' (or run apt upgrade via SSH).",
            "meaning": "Newer patched versions of important server software (such as CrowdSec, GnuPG, firewall libs, or PHP/Nginx) are ready to install.",
            "pros": "Closes known security holes and bug fixes before attackers automate exploits against them.",
            "cons": "Upgraded background services (e.g. CrowdSec or PHP-FPM) restart briefly for 1–3 seconds during installation.",
            "risk_if_ignored": "High over time — publicly known bugs in web/network packages are typically scanned by bots within 24–72 hours of disclosure.",
            "jump_tab": "updates",
            "jump_label": "Open Security Updates",
        }
    elif "reboot required" in title:
        out["advice"] = {
            "action": "Schedule a 2-minute maintenance window and reboot cleanly (sudo reboot) when users aren't active.",
            "meaning": "A Linux kernel or core C library security patch was installed, but the running server is still using the old version in memory until reboot.",
            "pros": "Activates the patched kernel and removes the remaining exposure window.",
            "cons": "All hosted sites, Mailcow, and Supabase will be offline for ~60–90 seconds during reboot.",
            "risk_if_ignored": "Medium–High — kernel privilege-escalation vulnerabilities remain exploitable until the new kernel boots.",
            "jump_tab": "updates",
            "jump_label": "View Reboot Details",
        }
    elif "root disk" in title:
        out["advice"] = {
            "action": "Check Local Vault archives, Docker unused images (docker system prune), and /var/backups/restore-staging for space to reclaim.",
            "meaning": "Your VPS root partition is filling up toward capacity.",
            "pros": "Freeing disk space early prevents database corruption and failed backups.",
            "cons": "Deleting old manual archives or unused Docker images is irreversible — double-check before removing.",
            "risk_if_ignored": "Critical — at 100% disk full, databases (Supabase/Mailcow), Nginx logs, and SSH logins can fail or corrupt data.",
            "jump_tab": "local",
            "jump_label": "Inspect Storage",
        }
    elif "memory usage high" in title:
        out["advice"] = {
            "action": "Check Top Processes in Host Telemetry to identify which container or worker spiked RAM.",
            "meaning": "Available RAM is running low and the server may begin swapping to disk.",
            "pros": "Catching a runaway process early avoids sudden OOM (Out-of-Memory) kills of Mailcow or Supabase.",
            "cons": "Restarting a leaky service briefly interrupts active connections.",
            "risk_if_ignored": "High — the Linux OOM killer may abruptly terminate PostgreSQL, Mailcow, or web services.",
            "jump_tab": "vps",
            "jump_label": "Check Top Processes",
        }
    elif "unhealthy docker" in title or "core service inactive" in title:
        out["advice"] = {
            "action": "Open Fleet & Services, inspect the affected container/service, and check its logs before restarting.",
            "meaning": "One or more critical services failed its health check or stopped running.",
            "pros": "Fast recovery restores website, email, or API availability before users notice.",
            "cons": "Restarting without reading logs may hide a recurring config or disk error.",
            "risk_if_ignored": "Critical — user-facing sites, email delivery, or security enforcement may be down right now.",
            "jump_tab": "fleet",
            "jump_label": "Inspect Fleet",
        }
    elif "backup" in title or "google drive" in title:
        out["advice"] = {
            "action": "Check Recovery & Logs to see the exact error or cap warning, then run a Local or GDrive backup once resolved.",
            "meaning": "Your automated backup pipeline reported an issue, warning, or pending state.",
            "pros": "Fixing backup issues promptly guarantees you always have a clean rollback point.",
            "cons": "Running a manual retry uses temporary CPU and upload bandwidth.",
            "risk_if_ignored": "Critical — if your VPS fails or gets compromised without a fresh backup, recent data cannot be recovered.",
            "jump_tab": "recovery",
            "jump_label": "Inspect Backup Logs",
        }
    elif "ssl" in title:
        out["advice"] = {
            "action": "Test renewal with 'sudo certbot renew --dry-run' and check certbot.timer in Crons & Timers.",
            "meaning": "A Let's Encrypt HTTPS certificate is approaching expiration.",
            "pros": "Prevents scary browser security warnings and broken HTTPS/mail TLS connections.",
            "cons": "Requires port 80/443 reachable for Let's Encrypt validation.",
            "risk_if_ignored": "High — expired certificates block visitors from opening your websites and break email clients.",
            "jump_tab": "fleet",
            "jump_label": "View Certificates",
        }
    else:
        out["advice"] = {
            "action": "Review the affected section and confirm whether this behavior is expected.",
            "meaning": "An informational operational notice was detected on the VPS.",
            "pros": "Staying aware of minor notices prevents surprises later.",
            "cons": "Minimal effort required.",
            "risk_if_ignored": "Low.",
            "jump_tab": "overview",
            "jump_label": "Overview",
        }

    return out


def build_threat_advice(threats: dict[str, Any]) -> list[dict[str, str]]:
    """Build plain-English response guidance tailored to the real threat patterns seen on this VPS."""
    cs = threats.get("crowdsec") or {}
    scenarios = {s.get("label", "") for s in (cs.get("top_scenarios") or [])}
    probes = (threats.get("web_probes") or {}).get("total_detected") or 0
    advice_cards: list[dict[str, str]] = []

    if any("open-proxy" in s or "probing" in s or "crawl" in s for s in scenarios) or probes > 0:
        advice_cards.append({
            "severity": "info",
            "threat": "Automated Web Probing & Open-Proxy Scans",
            "whats_happening": "Bots are testing whether your Nginx server can be abused as an anonymous proxy or exposes hidden files (/.env, /wp-admin, /cgi-bin).",
            "action": "Keep CrowdSec + Firewall Bouncer active, ensure every Nginx server block denies dotfiles (location ~ /\\.) and only proxies expected domains.",
            "pros": "Attackers get dropped automatically at the firewall after a handful of 404/403 hits, cutting server load and noise.",
            "cons": "Security scanners or misconfigured crawlers from legitimate cloud providers may get banned for 4 hours.",
            "risk_if_ignored": "Medium — if an accidental test file, backup zip, or .env file is ever placed in /var/www, these bots find and steal credentials within minutes.",
        })

    if any("CVE-" in s or "backdoors" in s or "wordpress" in s or "rce" in s.lower() for s in scenarios):
        advice_cards.append({
            "severity": "warning",
            "threat": "Exploit & Backdoor Attempts (RCE / CVE / Webshells)",
            "whats_happening": "Attackers specifically fired known Remote Code Execution (e.g., CVE-2022-41082, router/PHP backdoors, WordPress install probes) at your public IP.",
            "action": "Install pending Security Updates regularly, verify no unused PHP/CMS scripts exist in /var/www, and schedule daily CrowdSec hub signature updates.",
            "pros": "Keeping PHP, Nginx, and CrowdSec patched neutralizes 99% of automated exploit kits before they can execute code.",
            "cons": "Requires brief service reloads during upgrades and occasional review of /var/www.",
            "risk_if_ignored": "Critical — a single unpatched RCE vulnerability in PHP or a web app lets an attacker take full control of the web user, steal databases, or deploy ransomware.",
        })

    advice_cards.append({
        "severity": "info",
        "threat": "SSH & XRDP Remote Access Hardening",
        "whats_happening": "Your server exposes SSH and XRDP (port 3389 in UFW), which are prime targets for automated credential-stuffing bots worldwide.",
        "action": "Prefer accessing XRDP/admin ports over Tailscale (your Tailnet IP) instead of public port 3389, and keep SSH restricted to ED25519 keys only.",
        "pros": "Closing public port 3389 and using Tailscale makes XRDP completely invisible to internet scanners while keeping your access seamless.",
        "cons": "You must have Tailscale connected on your laptop/phone before starting an RDP session.",
        "risk_if_ignored": "High — public RDP (port 3389) is one of the #1 entry vectors for ransomware attacks if any desktop user has a guessable password.",
    })

    advice_cards.append({
        "severity": "info",
        "threat": "Keep CrowdSec Signatures & Backups Verified",
        "whats_happening": "CrowdSec is your primary shield blocking live IPs, and Restic (Local + Google Drive) is your recovery safety net.",
        "action": "Add the 2 recommended crons below (daily CrowdSec hub upgrade at 04:15 + weekly restic integrity check on Sundays at 05:00).",
        "pros": "Automatically receives new zero-day attack detectors every morning and verifies your backups are readable before you ever need them.",
        "cons": "Adds ~10 seconds of daily hub check and a few minutes of low-priority disk I/O once a week on Sunday.",
        "risk_if_ignored": "Medium — stale detection rules miss newly disclosed exploits, and unverified backups carry hidden recovery risk.",
    })

    return advice_cards


# Package family risk knowledge base (plain-English "what could happen if unpatched")
PKG_RISK_RULES: list[tuple[re.Pattern, str, str, str]] = [
    (
        re.compile(r"^php", re.I),
        "Web Runtime (High Exposure)",
        "Unpatched PHP bugs (such as CGI argument injection, memory corruption, or request-smuggling flaws) can let remote attackers run arbitrary code on your server or bypass authentication on PHP handlers.",
        "PHP vulnerability exploit",
    ),
    (
        re.compile(r"^nginx", re.I),
        "Public Web Reverse Proxy",
        "Nginx vulnerabilities can cause Denial of Service (crashing all sites), HTTP request smuggling, or memory disclosure across your hosted domains.",
        "Nginx security vulnerability",
    ),
    (
        re.compile(r"^crowdsec", re.I),
        "Active Intrusion Prevention",
        "Running an older CrowdSec engine can miss newer parser features or suffer parser/bouncer bugs that temporarily stop malicious IPs from being banned.",
        "CrowdSec release security",
    ),
    (
        re.compile(r"^(gnupg|gpg|dirmngr|keyboxd)", re.I),
        "Cryptographic Trust & Package Verification",
        "GnuPG verifies software signatures and encrypted keys. Flaws here can allow signature spoofing, key parsing crashes, or tampered package metadata.",
        "GnuPG vulnerability CVE",
    ),
    (
        re.compile(r"^(libnftables|nftables|ufw|iptables)", re.I),
        "Kernel Firewall Rule Engine",
        "Bugs in nftables libraries can cause firewall rule-loading errors or allow malformed rules to fail, weakening UFW and CrowdSec firewall blocking.",
        "nftables Linux vulnerability",
    ),
    (
        re.compile(r"^(openssl|libssl|libgnutls|ca-certificates)", re.I),
        "TLS / HTTPS Encryption",
        "TLS library bugs can enable traffic interception (MITM), certificate validation bypasses, or remote crashes in HTTPS and Mailcow mail services.",
        "OpenSSL vulnerability CVE",
    ),
    (
        re.compile(r"^openssh", re.I),
        "Remote Shell Access",
        "Critical OpenSSH flaws (such as pre-auth race conditions or memory bugs) can lead to unauthenticated remote root compromise over the internet.",
        "OpenSSH vulnerability CVE",
    ),
    (
        re.compile(r"^(linux-image|linux-headers|linux-libc)", re.I),
        "OS Kernel",
        "Kernel flaws (eBPF, netfilter, io_uring) allow a compromised app or container to escape into full root control of the host VPS.",
        "Linux kernel privilege escalation CVE",
    ),
    (
        re.compile(r"^(docker|containerd|runc)", re.I),
        "Container Runtime",
        "Container runtime exploits can allow a compromised web app inside Docker (Mailcow/Supabase) to escape the container onto the host VPS.",
        "Docker containerd runc container escape CVE",
    ),
    (
        re.compile(r"^google-chrome|^chromium|^libjavascriptcore", re.I),
        "Browser & JS Engine",
        "Chrome/V8 and WebKit zero-days (use-after-free, out-of-bounds writes) are frequently exploited in the wild when rendering untrusted webpages or headless automation.",
        "Google Chrome zero-day vulnerability",
    ),
    (
        re.compile(r"^(systemd|libnss-systemd|sudo|libc6|polkit)", re.I),
        "Core System Privileges",
        "Privilege escalation or authentication bypasses in core OS daemons can let a low-privileged account gain root access.",
        "Ubuntu systemd sudo vulnerability",
    ),
    (
        re.compile(r"^(curl|libcurl|python3|postgresql|redis)", re.I),
        "Network / App Runtime",
        "Memory corruption or protocol-handling bugs can be triggered by untrusted API responses or malicious database/cache inputs.",
        "Ubuntu security notice CVE",
    ),
]


def enrich_package_risks(packages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach plain-English risk explanation + Ubuntu Tracker / NVD / Security News links to each package."""
    enriched: list[dict[str, Any]] = []
    for pkg in packages:
        name = pkg.get("name") or ""
        role = "Standard OS Package"
        risk_text = "Contains stability bug fixes or minor security hardening from Ubuntu's maintenance updates. Delaying occasionally causes dependency drift."
        news_query = f"Ubuntu {name} security update"

        for pat, r_role, r_text, r_query in PKG_RISK_RULES:
            if pat.search(name):
                role = r_role
                risk_text = r_text
                news_query = r_query
                break

        q_pkg = urllib.parse.quote(name)
        q_news = urllib.parse.quote(news_query)
        enriched.append({
            **pkg,
            "role": role,
            "risk_if_unpatched": risk_text,
            "links": {
                "ubuntu_cve": f"https://ubuntu.com/security/cves?package={q_pkg}",
                "ubuntu_usn": f"https://ubuntu.com/security/notices?details={q_pkg}",
                "nvd": f"https://nvd.nist.gov/vuln/search/results?query={q_pkg}",
                "news": f"https://www.bleepingcomputer.com/search/?q={q_news}",
            },
        })
    return enriched
