#!/usr/bin/env bash
# Pre-commit / pre-push privacy & secret audit for Nexus Patrol.
# Usage:
#   bash scripts/privacy-audit.sh
#   PRIVACY_BLOCKLIST="1.2.3.4|myuser|mydomain.com" bash scripts/privacy-audit.sh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

FAIL=0

echo "=== [1/4] Checking for forbidden runtime/secret files ==="
FORBIDDEN_FILES=$(find . -maxdepth 3 \
  \( -name ".auth.json" -o -name ".restore-request.json" -o -name "config.json" \
     -o -name ".env" -o -name "*.db" -o -name "*.db-wal" -o -name "*.db-shm" \
     -o -name "*recovery-card*" -o -name "nginx-*.conf" \) \
  -not -path "./.git/*" -not -path "./.venv/*")
if [ -n "$FORBIDDEN_FILES" ]; then
  echo "FAIL: Forbidden runtime/secret files found:"
  echo "$FORBIDDEN_FILES"
  FAIL=1
else
  echo "OK: No forbidden runtime/secret files present."
fi

echo "=== [2/4] Scanning for hardcoded secrets/tokens ==="
if grep -rnE "(BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16})" \
  --exclude-dir=.git --exclude-dir=.venv --exclude-dir=__pycache__ --exclude="privacy-audit.sh" .; then
  echo "FAIL: Possible secret/key material detected!"
  FAIL=1
else
  echo "OK: No private keys or API tokens detected."
fi

echo "=== [3/4] Scanning for hardcoded non-RFC5737 public IPv4 addresses ==="
# Allows RFC1918, loopback, link-local, Tailscale CGNAT (100.64.0.0/10), 0.0.0.0, and RFC5737 doc ranges (192.0.2, 198.51.100, 203.0.113)
PUBLIC_IPS=$(grep -rnEo '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' \
  --exclude-dir=.git --exclude-dir=.venv --exclude-dir=__pycache__ --exclude="privacy-audit.sh" . \
  | grep -vE ':(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|169\.254\.|100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.|0\.0\.0\.0|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|1\.1\.1\.1|8\.8\.8\.8)' || true)
if [ -n "$PUBLIC_IPS" ]; then
  echo "WARN/CHECK: Non-private IPv4 literals found (verify these are doc/example IPs only):"
  echo "$PUBLIC_IPS"
  FAIL=1
else
  echo "OK: No unexpected public IPv4 literals found."
fi

echo "=== [4/4] Checking custom PRIVACY_BLOCKLIST (if provided) ==="
if [ -n "${PRIVACY_BLOCKLIST:-}" ]; then
  if grep -rnE "$PRIVACY_BLOCKLIST" \
    --exclude-dir=.git --exclude-dir=.venv --exclude-dir=__pycache__ --exclude="privacy-audit.sh" .; then
    echo "FAIL: Custom blocklist term matched!"
    FAIL=1
  else
    echo "OK: Zero matches against custom PRIVACY_BLOCKLIST."
  fi
else
  echo "INFO: Set PRIVACY_BLOCKLIST='term1|term2' to check for personal identifiers."
fi

if [ "$FAIL" -ne 0 ]; then
  echo ""
  echo "AUDIT FAILED — fix the findings above before committing/pushing."
  exit 1
fi

echo ""
echo "AUDIT PASSED — repository is clean."
