"""Security utilities: password hashing, signed sessions, RBAC, and privacy protection."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any

from fastapi import HTTPException, Request, status

from app.config import SECRET_KEY, SESSION_COOKIE_NAME, SESSION_MAX_AGE_SECONDS
from app.database import db_session

PBKDF2_ITERATIONS = 120_000


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS,
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, iter_str, salt, expected_hex = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            int(iter_str),
        )
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def hash_tracking_code(code: str) -> str:
    normalized = code.strip().upper()
    return hmac.new(
        SECRET_KEY.encode("utf-8"),
        f"track:{normalized}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_tracking_code(code: str, stored_hash: str) -> bool:
    return hmac.compare_digest(hash_tracking_code(code), stored_hash)


def generate_complaint_id(year: int, seq_num: int) -> str:
    suffix = secrets.token_hex(2).upper()
    return f"CS-{year}-{seq_num:04d}-{suffix}"


def generate_tracking_code() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(8))


def create_session_token(user_id: int, role: str) -> str:
    payload = {
        "uid": user_id,
        "role": role,
        "exp": int(time.time()) + SESSION_MAX_AGE_SECONDS,
        "nonce": secrets.token_hex(8),
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    sig = hmac.new(SECRET_KEY.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def decode_session_token(token: str) -> dict[str, Any] | None:
    if not token or "." not in token:
        return None
    try:
        b64, sig = token.rsplit(".", 1)
        expected = hmac.new(SECRET_KEY.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def get_optional_user(request: Request) -> dict[str, Any] | None:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        return None
    payload = decode_session_token(token)
    if not payload:
        return None
    uid = payload.get("uid")
    with db_session() as conn:
        row = conn.execute(
            """
            SELECT u.id, u.full_name, u.email, u.role, u.approval_status,
                   u.department_or_title, u.jurisdiction_state, u.jurisdiction_district,
                   u.ngo_id, u.is_demo, n.name AS ngo_name
            FROM users u
            LEFT JOIN ngo_organizations n ON u.ngo_id = n.id
            WHERE u.id = ?
            """,
            (uid,),
        ).fetchone()
    if not row or row["approval_status"] != "approved":
        return None
    return dict(row)


def require_user(request: Request) -> dict[str, Any]:
    user = get_optional_user(request)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please sign in to continue.",
        )
    return user


def require_roles(request: Request, allowed_roles: set[str]) -> dict[str, Any]:
    user = require_user(request)
    if user["role"] not in allowed_roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied. Your account role does not have permission for this resource.",
        )
    return user


def sanitize_filename(filename: str) -> str:
    base = re.sub(r"[^a-zA-Z0-9._-]", "_", filename or "evidence")
    return base[:120]


def mask_contact(contact: str) -> str:
    if not contact:
        return "Protected / Not provided"
    if "@" in contact:
        local, domain = contact.split("@", 1)
        shown = local[:2] + ("*" * max(2, len(local) - 2))
        return f"{shown}@{domain}"
    digits = re.sub(r"\D", "", contact)
    if len(digits) >= 4:
        return "*" * (len(digits) - 3) + digits[-3:]
    return "****"


def privacy_jitter_coord(seed_text: str, lat: float, lng: float) -> tuple[float, float]:
    """Deterministically offsets public coordinates by ~1-3 km so exact spots are never exposed."""
    digest = hashlib.sha256(seed_text.encode("utf-8")).digest()
    lat_offset = ((digest[0] / 255.0) - 0.5) * 0.045
    lng_offset = ((digest[1] / 255.0) - 0.5) * 0.045
    return round(lat + lat_offset, 4), round(lng + lng_offset, 4)


def log_audit(
    actor_user_id: int | None,
    actor_role: str,
    action: str,
    entity_type: str,
    entity_id: str = "",
    details: str = "",
    ip_address: str = "",
) -> None:
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (actor_user_id, actor_role, action, entity_type, entity_id, details, ip_address, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (actor_user_id, actor_role, action, entity_type, str(entity_id), details, ip_address, now),
        )


def create_notification(
    title: str,
    message: str,
    level: str = "info",
    user_id: int | None = None,
    role_target: str | None = None,
    related_complaint_id: str = "",
) -> None:
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO notifications (user_id, role_target, title, message, level, related_complaint_id, is_read, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (user_id, role_target, title, message, level, related_complaint_id, now),
        )
