#!/usr/bin/env bash
# Nexus Patrol installer — sets up unprivileged web service, root collector timer,
# allowlisted sudoers bridge, and initial login credentials.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: Please run with sudo: sudo bash install.sh" >&2
  exit 1
fi

INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_USER="${APP_USER:-${SUDO_USER:-}}"
if [ -z "$APP_USER" ] || [ "$APP_USER" = "root" ]; then
  echo "ERROR: Could not detect a non-root user. Run via sudo from a regular user or pass APP_USER=<user>." >&2
  exit 1
fi
APP_GROUP="$(id -gn "$APP_USER")"
SHARED_BAN_GROUP="${SHARED_BAN_GROUP:-}"

echo "=== Nexus Patrol Installer ==="
echo "  Install dir : $INSTALL_DIR"
echo "  App user    : $APP_USER ($APP_GROUP)"
echo ""

echo "=== [1/7] Setting up Python virtual environment ==="
if [ ! -d "$INSTALL_DIR/.venv" ]; then
  sudo -u "$APP_USER" python3 -m venv "$INSTALL_DIR/.venv"
fi
sudo -u "$APP_USER" "$INSTALL_DIR/.venv/bin/pip" install --quiet --upgrade pip
sudo -u "$APP_USER" "$INSTALL_DIR/.venv/bin/pip" install --quiet -r "$INSTALL_DIR/requirements.txt"

if [ ! -f "$INSTALL_DIR/config.json" ] && [ -f "$INSTALL_DIR/config.example.json" ]; then
  echo "=== [2/7] Creating default config.json from config.example.json ==="
  sudo -u "$APP_USER" cp "$INSTALL_DIR/config.example.json" "$INSTALL_DIR/config.json"
else
  echo "=== [2/7] Keeping existing config.json ==="
fi

echo "=== [3/7] Installing root-owned collector & allowlisted action helper ==="
mkdir -p /usr/local/lib/vps-dashboard /var/lib/vps-dashboard /etc/vps-dashboard \
         /var/lib/vps-dashboard/ban-requests /var/lib/vps-dashboard/restore-requests
chown root:root /usr/local/lib/vps-dashboard /var/lib/vps-dashboard /etc/vps-dashboard
chown "root:${APP_GROUP}" /var/lib/vps-dashboard/ban-requests /var/lib/vps-dashboard/restore-requests
chmod 0755 /usr/local/lib/vps-dashboard /var/lib/vps-dashboard /etc/vps-dashboard
chmod 0770 /var/lib/vps-dashboard/ban-requests /var/lib/vps-dashboard/restore-requests
if [ -f "$INSTALL_DIR/config.json" ]; then
  install -o root -g root -m 0644 "$INSTALL_DIR/config.json" /etc/vps-dashboard/config.json
fi

if [ -n "$SHARED_BAN_GROUP" ]; then
  chown "root:${SHARED_BAN_GROUP}" /var/lib/vps-dashboard/ban-requests
fi

install -o root -g root -m 0644 "$INSTALL_DIR/app/cron_utils.py" /usr/local/lib/vps-dashboard/cron_utils.py
install -o root -g root -m 0755 "$INSTALL_DIR/collector/collect_status.py" /usr/local/sbin/vps-dashboard-collect
install -o root -g root -m 0755 "$INSTALL_DIR/collector/vps-dashboard-action" /usr/local/sbin/vps-dashboard-action
install -o root -g root -m 0700 "$INSTALL_DIR/collector/vps-backup-mode" /usr/local/sbin/vps-backup-mode
install -o root -g root -m 0700 "$INSTALL_DIR/collector/vps-restore-stage" /usr/local/sbin/vps-restore-stage
install -o root -g root -m 0700 "$INSTALL_DIR/collector/vps-system-update" /usr/local/sbin/vps-system-update
install -o root -g root -m 0700 "$INSTALL_DIR/collector/vps-crowdsec-ban" /usr/local/sbin/vps-crowdsec-ban
install -o root -g root -m 0700 "$INSTALL_DIR/collector/vps-backup-policy" /usr/local/sbin/vps-backup-policy
install -o root -g root -m 0755 "$INSTALL_DIR/collector/vps-backup.sh" /usr/local/sbin/vps-backup.sh
install -o root -g root -m 0755 "$INSTALL_DIR/cli/vps-ops-cli" /usr/local/bin/vps-ops-cli

echo "=== [4/7] Installing narrow sudoers rule for allowlisted actions ==="
SUDOERS_TMP=$(mktemp)
cat >"$SUDOERS_TMP" <<EOF
# Allow unprivileged Nexus Patrol user to invoke ONLY allowlisted non-arbitrary actions.
${APP_USER} ALL=(root) NOPASSWD: /usr/local/sbin/vps-dashboard-action collect, /usr/local/sbin/vps-dashboard-action collect-remote, /usr/local/sbin/vps-dashboard-action run-backup, /usr/local/sbin/vps-dashboard-action run-backup-local, /usr/local/sbin/vps-dashboard-action run-backup-gdrive, /usr/local/sbin/vps-dashboard-action run-backup-all, /usr/local/sbin/vps-dashboard-action run-restore, /usr/local/sbin/vps-dashboard-action run-update, /usr/local/sbin/vps-dashboard-action run-ban, /usr/local/sbin/vps-dashboard-action run-policy
EOF
if [ -n "$SHARED_BAN_GROUP" ]; then
  echo "%${SHARED_BAN_GROUP} ALL=(root) NOPASSWD: /usr/local/sbin/vps-dashboard-action run-ban" >>"$SUDOERS_TMP"
fi
visudo -cf "$SUDOERS_TMP"
install -o root -g root -m 0440 "$SUDOERS_TMP" /etc/sudoers.d/vps-dashboard
rm -f "$SUDOERS_TMP"

echo "=== [5/7] Installing systemd units ==="
for unit in \
  vps-dashboard-collect.service \
  vps-dashboard-collect-remote.service \
  vps-dashboard-collect.timer \
  vps-backup-local.service \
  vps-backup-gdrive.service \
  vps-backup-all.service \
  vps-restore-stage.service \
  vps-system-update.service \
  vps-crowdsec-ban.service \
  vps-backup-policy.service
do
  install -o root -g root -m 0644 "$INSTALL_DIR/systemd/$unit" "/etc/systemd/system/$unit"
done

UNIT_TMP=$(mktemp)
sed \
  -e "s|__APP_USER__|${APP_USER}|g" \
  -e "s|__APP_GROUP__|${APP_GROUP}|g" \
  -e "s|__INSTALL_DIR__|${INSTALL_DIR}|g" \
  "$INSTALL_DIR/systemd/vps-dashboard.service" >"$UNIT_TMP"
install -o root -g root -m 0644 "$UNIT_TMP" /etc/systemd/system/vps-dashboard.service
rm -f "$UNIT_TMP"

systemctl daemon-reload
systemctl enable --now vps-dashboard-collect.timer

echo "=== [6/7] Checking login credentials (.auth.json) ==="
if [ ! -f "$INSTALL_DIR/.auth.json" ]; then
  if [ -t 0 ]; then
    sudo -u "$APP_USER" "$INSTALL_DIR/.venv/bin/python" -m app.auth
  else
    echo "WARN: .auth.json not found (non-interactive shell). Create credentials before signing in:"
    echo "  sudo -u $APP_USER $INSTALL_DIR/.venv/bin/python -m app.auth"
  fi
else
  echo "Existing .auth.json found — keeping current credentials."
fi

echo "=== [7/7] Running initial collector snapshot & starting Nexus Patrol ==="
/usr/bin/python3 /usr/local/sbin/vps-dashboard-collect || echo "WARN: Initial snapshot had warnings; inspect /var/lib/vps-dashboard/status.json"

systemctl enable --now vps-dashboard.service
systemctl restart vps-dashboard.service

sleep 2
systemctl --no-pager status vps-dashboard.service | head -n 15 || true
echo ""
echo "Done! Nexus Patrol is listening on:"
echo "  - Localhost: http://127.0.0.1:8090"
TS_IP=$(tailscale ip -4 2>/dev/null | head -n1 || true)
if [ -n "$TS_IP" ]; then
  echo "  - Tailscale: http://${TS_IP}:8090"
fi
