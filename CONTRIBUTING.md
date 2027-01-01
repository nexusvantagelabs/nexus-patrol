# Contributing to Nexus Patrol

Contributions are welcome! Please keep the project **lightweight, secure, and dependency-minimal**.

## Guidelines

1. **Minimal Dependencies:** Avoid adding heavy Python or JavaScript frameworks. The frontend is intentionally vanilla HTML/CSS/JS and the backend uses `fastapi`, `uvicorn`, and `psutil`.
2. **Preserve Privilege Separation:** Never read root-only secrets (such as `/root/.config/rclone/rclone.conf` or Restic passwords) from the unprivileged web app. Keep privileged operations inside `collector/` with strict input validation and `argv`-list subprocess execution (`shell=False`).
3. **Never Commit Personal Data:** Never commit `.auth.json`, `config.json`, `data/*.db`, IPs, hostnames, or credentials. Run `bash scripts/privacy-audit.sh` before opening a pull request.
4. **Syntax & Smoke Checks:**
   ```bash
   python3 -m py_compile app/*.py collector/collect_status.py collector/vps-crowdsec-ban collector/vps-restore-stage cli/vps-ops-cli
   bash -n install.sh collector/vps-dashboard-action collector/vps-backup-mode collector/vps-system-update
   ```

## License

By contributing, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
