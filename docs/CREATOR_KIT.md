# Nexus Patrol — Content Creator & Showcase Kit

Everything you need to feature **Nexus Patrol** in a YouTube video, TikTok/Reels/Shorts, X thread, newsletter, or blog post — **zero real server needed** thanks to built-in `--demo` mode.

---

## 60-Second Live Demo Setup (Safe for Screen Recording)

```bash
git clone https://github.com/nexusvantagelabs/nexus-patrol.git
cd nexus-patrol
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m app.runner --demo
```

Open **http://127.0.0.1:8090** — every hostname, IP (`203.0.113.*`, `198.51.100.*`, `192.0.2.*`), and log line is synthetic RFC 5737 data. Safe to record, stream, and screenshot with zero risk of leaking your real infrastructure.

---

## Viral Hook Ideas

### YouTube / Long-Form Titles
* *"I Caught AI Bots Scanning My VPS in Minutes — So I Built a Zero-Bloat Security Console"*
* *"Stop Paying for VPS Backups That Die With Your Server (3-2-1 Restic Walkthrough)"*
* *"Why Most Self-Hosted Server Dashboards Are a Security Risk (And How Privilege Separation Fixes It)"*
* *"One 3-Dependency Python App Replaced My Bloated Server Panel"*

### Short-Form (60–75s Reel / TikTok / Short) Script
* **0:00–0:05 (Hook):** *"Your fresh VPS gets attacked before you even finish installing Nginx. And in the era of AI-powered recon, bots don't sleep."*
* **0:05–0:18 (Problem):** *"Most people either run SSH blind, install a bloated panel that runs as root on `0.0.0.0`, or blindly trust their VPS provider's paid backup add-on — which dies if the provider account gets locked."*
* **0:18–0:42 (Reveal):** Show **Overview** → **Threat & Intrusion** → **Security Updates** → **Local & Google Drive Vaults** in `--demo` mode. Call out:
  * Never binds to `0.0.0.0` (Tailscale + localhost only)
  * Web app never sees root secrets
  * Anti-lockout CrowdSec bans
  * CISA KEV + Ubuntu USN risk triage in plain English
  * Non-destructive **Stage Restore** (never overwrites live files!)
* **0:42–0:55 (Proof / Numbers):** *"Only 3 Python dependencies. Zero Node build step. Under a minute to try in `--demo` mode. Apache 2.0 open source."*
* **0:55–1:05 (CTA):** *"Search `nexusvantagelabs/nexus-patrol` on GitHub — drop a star and run `--demo` on your laptop today."*

---

## X / Threads / LinkedIn Post Template

> In 2027, automated AI-assisted recon hits a brand-new VPS in minutes.
>
> Most solo builders either:
> 1. Flying blind over SSH
> 2. Expose a heavy admin panel running as root
> 3. Rely *only* on their VPS provider's backup add-on
>
> We open-sourced **Nexus Patrol** (Apache 2.0):
> - Only 3 Python deps (`fastapi`, `uvicorn`, `psutil`)
> - Strict privilege separation (`ProtectSystem=strict`, never binds `0.0.0.0`)
> - CrowdSec + Fail2Ban defense with anti-lockout guards
> - CISA KEV + Ubuntu USN triage in plain English
> - Dual-tier Restic backups (local + off-site) + non-destructive **Stage Restore**
>
> Try the full UI in 60s with synthetic `--demo` data:
> https://github.com/nexusvantagelabs/nexus-patrol

---

## Press & Brand Notes

* **Name:** Nexus Patrol (by Nexus Vantage Labs)
* **License:** Apache License 2.0
* **Social Preview Asset:** `docs/social-banner.png` (1280×640, ready to upload to GitHub or use as a video thumbnail base)
* **Screenshots:** `docs/screenshots/*.png` (all captured from `--demo` mode — free to reuse in articles, thumbnails, and reviews with attribution)
