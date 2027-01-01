"""Salted PBKDF2-HMAC-SHA256 authentication and signed HttpOnly session cookie middleware."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request, Response

from .config import get_whatsapp_bin

BASE_DIR = Path(__file__).resolve().parent.parent
AUTH_FILE = BASE_DIR / ".auth.json"
COOKIE_NAME = "vps_ops_session"
PBKDF2_ITERS = 200_000
DEFAULT_TTL_SECONDS = 24 * 3600
REMEMBER_TTL_SECONDS = 7 * 24 * 3600

# In-memory login brute-force limiter: max 8 failures per 5 min per IP
_rate_lock = threading.Lock()
_failed_attempts: dict[str, list[float]] = defaultdict(list)
MAX_FAILURES = 8
WINDOW_SECONDS = 300

# In-memory WhatsApp OTP state (hashed only — never stored or logged in plaintext)
OTP_TTL_SECONDS = 300          # 5 minutes
OTP_COOLDOWN_SECONDS = 60      # 60s between sends
OTP_MAX_VERIFY_ATTEMPTS = 5
OTP_MAX_REQUESTS_WINDOW = 5    # max 5 sends per 15 min
OTP_REQUEST_WINDOW_SECONDS = 900
OTP_CODE_RE = re.compile(r"^\d{6}$")

_otp_lock = threading.Lock()
_pending_otp: dict[str, Any] | None = None  # {"hash": str, "exp": float, "attempts": int, "sent_at": float}
_otp_requests: list[float] = []


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERS)
    return salt.hex(), dk.hex()


def write_auth_config(username: str, password: str, path: Path = AUTH_FILE) -> None:
    salt_hex, pw_hash = hash_password(password)
    secret_key = secrets.token_hex(32)
    payload = {
        "username": username,
        "salt": salt_hex,
        "password_hash": pw_hash,
        "iterations": PBKDF2_ITERS,
        "session_secret": secret_key,
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.chmod(path, 0o600)


def load_auth_config(path: Path = AUTH_FILE) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def verify_credentials(username: str, password: str) -> bool:
    cfg = load_auth_config()
    if not cfg:
        return False
    expected_user = str(cfg.get("username", ""))
    salt_hex = str(cfg.get("salt", ""))
    expected_hash = str(cfg.get("password_hash", ""))
    iters = int(cfg.get("iterations", PBKDF2_ITERS))
    if not (expected_user and salt_hex and expected_hash):
        return False
    user_ok = hmac.compare_digest(username.strip(), expected_user)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), iters).hex()
    pw_ok = hmac.compare_digest(dk, expected_hash)
    return user_ok and pw_ok


def _sign(data: bytes, secret_hex: str) -> str:
    sig = hmac.new(bytes.fromhex(secret_hex), data, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")


def create_session_token(username: str, ttl: int = DEFAULT_TTL_SECONDS) -> str:
    cfg = load_auth_config()
    if not cfg or not cfg.get("session_secret"):
        raise RuntimeError("Auth config missing")
    exp = int(time.time()) + ttl
    payload_bytes = json.dumps({"u": username, "exp": exp}, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")
    sig = _sign(b64.encode("ascii"), cfg["session_secret"])
    return f"{b64}.{sig}"


def verify_session_token(token: str | None) -> str | None:
    if not token or "." not in token:
        return None
    cfg = load_auth_config()
    if not cfg or not cfg.get("session_secret"):
        return None
    parts = token.split(".", 1)
    if len(parts) != 2:
        return None
    b64, sig = parts
    expected_sig = _sign(b64.encode("ascii"), cfg["session_secret"])
    if not hmac.compare_digest(sig, expected_sig):
        return None
    try:
        padded = b64 + "=" * (-len(b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if int(data.get("exp", 0)) < int(time.time()):
            return None
        user = str(data.get("u", ""))
        if not hmac.compare_digest(user, str(cfg.get("username", ""))):
            return None
        return user
    except Exception:
        return None


def check_rate_limit(client_ip: str) -> None:
    now = time.time()
    with _rate_lock:
        recent = [t for t in _failed_attempts[client_ip] if now - t < WINDOW_SECONDS]
        _failed_attempts[client_ip] = recent
        if len(recent) >= MAX_FAILURES:
            raise HTTPException(
                status_code=429,
                detail="Too many failed sign-in attempts. Please wait 5 minutes and try again.",
            )


def record_login_failure(client_ip: str) -> None:
    with _rate_lock:
        _failed_attempts[client_ip].append(time.time())


def clear_login_failures(client_ip: str) -> None:
    with _rate_lock:
        _failed_attempts.pop(client_ip, None)


def set_session_cookie(response: Response, username: str, remember: bool = False) -> None:
    ttl = REMEMBER_TTL_SECONDS if remember else DEFAULT_TTL_SECONDS
    token = create_session_token(username, ttl=ttl)
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        max_age=ttl,
        httponly=True,
        samesite="lax",
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=COOKIE_NAME, path="/", samesite="lax")


def require_auth(request: Request) -> str:
    if os.environ.get("NEXUS_PATROL_DEMO", "").strip().lower() in {"1", "true", "yes"}:
        return "demo"
    token = request.cookies.get(COOKIE_NAME)
    user = verify_session_token(token)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return user


def _hash_otp(code: str, secret_hex: str) -> str:
    return hmac.new(bytes.fromhex(secret_hex), code.encode("ascii"), hashlib.sha256).hexdigest()


def create_whatsapp_otp() -> tuple[str, int, int]:
    """Generate a single-use 6-digit OTP and store only its HMAC digest.

    Returns (plaintext_code_for_delivery, expires_in_sec, cooldown_sec).
    Raises HTTPException(429) if cooldown or window limit is exceeded.
    """
    global _pending_otp
    cfg = load_auth_config()
    if not cfg or not cfg.get("session_secret"):
        raise HTTPException(status_code=500, detail="Auth configuration missing.")

    now = time.time()
    with _otp_lock:
        if _pending_otp is not None:
            elapsed = now - float(_pending_otp.get("sent_at", 0.0))
            if elapsed < OTP_COOLDOWN_SECONDS:
                wait = max(1, int(OTP_COOLDOWN_SECONDS - elapsed))
                raise HTTPException(
                    status_code=429,
                    detail=f"Please wait {wait}s before requesting another WhatsApp OTP.",
                    headers={"Retry-After": str(wait)},
                )
        recent = [t for t in _otp_requests if now - t < OTP_REQUEST_WINDOW_SECONDS]
        _otp_requests[:] = recent
        if len(recent) >= OTP_MAX_REQUESTS_WINDOW:
            raise HTTPException(
                status_code=429,
                detail="Too many OTP requests. Please wait 15 minutes and try again.",
            )

        code = f"{secrets.randbelow(1_000_000):06d}"
        _pending_otp = {
            "hash": _hash_otp(code, cfg["session_secret"]),
            "exp": now + OTP_TTL_SECONDS,
            "attempts": 0,
            "sent_at": now,
        }
        _otp_requests.append(now)

    return code, OTP_TTL_SECONDS, OTP_COOLDOWN_SECONDS


def clear_pending_otp() -> None:
    global _pending_otp
    with _otp_lock:
        _pending_otp = None


def verify_whatsapp_otp(code: str) -> bool:
    """Constant-time verification of pending OTP; single-use and invalidated after max attempts."""
    global _pending_otp
    cleaned = (code or "").strip()
    if not OTP_CODE_RE.match(cleaned):
        return False
    cfg = load_auth_config()
    if not cfg or not cfg.get("session_secret"):
        return False

    now = time.time()
    with _otp_lock:
        if _pending_otp is None:
            return False
        if now > float(_pending_otp.get("exp", 0.0)):
            _pending_otp = None
            return False

        expected = str(_pending_otp.get("hash", ""))
        candidate = _hash_otp(cleaned, cfg["session_secret"])
        if hmac.compare_digest(candidate, expected):
            _pending_otp = None
            return True

        _pending_otp["attempts"] = int(_pending_otp.get("attempts", 0)) + 1
        if _pending_otp["attempts"] >= OTP_MAX_VERIFY_ATTEMPTS:
            _pending_otp = None
        return False


def send_whatsapp_otp(code: str) -> tuple[bool, str]:
    """Send OTP via optional configured WhatsApp dispatcher (disabled unless configured)."""
    send_bin = get_whatsapp_bin()
    if not send_bin or not Path(send_bin).exists():
        return False, "WhatsApp OTP dispatcher is not configured (set notifications.whatsapp_bin in config.json)."

    cfg = load_auth_config() or {}
    recipient = str(cfg.get("whatsapp_recipient") or "").strip()
    msg = (
        f"Nexus Patrol Login Code: {code}\n\n"
        f"Valid for 5 minutes. Single-use only.\n"
        f"If you did not request this code, ignore this message."
    )
    cmd = [send_bin, "--agent", "Nexus-Patrol-Auth", "--message", msg]
    if recipient:
        cmd.extend(["--to", recipient])

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
    except subprocess.TimeoutExpired:
        return False, "WhatsApp gateway timed out while sending OTP."
    except Exception as exc:
        return False, f"Failed to invoke WhatsApp dispatcher: {exc}"

    if proc.returncode == 0:
        return True, ""
    err = (proc.stderr or proc.stdout).strip()[:200]
    return False, err or "WhatsApp gateway rejected OTP message."


def _cli() -> int:
    import argparse
    import getpass

    parser = argparse.ArgumentParser(description="Initialize or update Nexus Patrol login credentials.")
    parser.add_argument("--username", default="", help="Admin username")
    parser.add_argument("--password", default="", help="Admin password (omit to prompt securely)")
    args = parser.parse_args()

    username = args.username.strip() or input("Admin username [admin]: ").strip() or "admin"
    password = args.password
    if not password:
        password = getpass.getpass("Admin password (min 10 chars): ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("ERROR: Passwords do not match.")
            return 1
    if len(password) < 10:
        print("ERROR: Password must be at least 10 characters.")
        return 1
    write_auth_config(username, password)
    print(f"Saved credentials for '{username}' to {AUTH_FILE} (mode 0600).")
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
