"""Hash-chained audit log: write, redact, serialize canonically, and verify events."""

from datetime import datetime, timezone
import hashlib
import json
import logging
import re
import threading

from flask import has_request_context, request
from sqlalchemy.exc import IntegrityError

from ..extensions import db
from ..models import AuditLog

logger = logging.getLogger("mlwaf.audit")

_GENESIS = "0" * 64
_AUDIT_LOCK = threading.RLock()
_EVENT_TYPE_RE = re.compile(r"^[a-z0-9_.:-]{1,64}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_MAX_DETAIL_STR_LEN = 500
_MAX_COMMIT_RETRIES = 3

# Keys whose values must never be persisted into audit log details.
_SENSITIVE_KEY_EXACT = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "pass",
        "pepper",
        "secret",
        "mfa_secret",
        "mfa_secret_encrypted",
        "totp",
        "totp_code",
        "otp",
        "recovery_code",
        "recovery_codes",
        "token",
        "access_token",
        "refresh_token",
        "csrf_token",
        "api_key",
        "authorization",
        "cookie",
        "session",
        "encryption_key",
        "mfa_enc_key",
        "secret_key",
        "private_key",
    }
)
_SENSITIVE_KEY_SUBSTRINGS = (
    "password",
    "secret",
    "token",
    "recovery_code",
    "api_key",
    "cookie",
    "enc_key",
    "private_key",
    "authorization",
)


def _is_sensitive_key(key: str) -> bool:
    norm = str(key).strip().lower()
    if norm in _SENSITIVE_KEY_EXACT:
        return True
    return any(sub in norm for sub in _SENSITIVE_KEY_SUBSTRINGS)


def _sanitize_value(value, key: str | None = None):
    if key is not None and _is_sensitive_key(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {
            str(k): _sanitize_value(v, key=str(k))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(v) for v in value]
    if isinstance(value, str):
        cleaned = _CTRL_CHARS_RE.sub(" ", value)
        if len(cleaned) > _MAX_DETAIL_STR_LEN:
            return cleaned[: _MAX_DETAIL_STR_LEN - 3] + "..."
        return cleaned
    return value


def _normalize_timestamp(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        return ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def _canonical_json(details: dict | None) -> str:
    """Redact secrets and serialize details deterministically for reproducible hashing."""
    if not details:
        return "{}"
    if not isinstance(details, dict):
        raise ValueError("Audit event details must be a dictionary or None.")
    sanitized = _sanitize_value(details)
    return json.dumps(sanitized, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def _validate_event_type(event_type: str) -> str:
    if not isinstance(event_type, str) or not _EVENT_TYPE_RE.fullmatch(event_type):
        raise ValueError(
            "Invalid event_type; must be 1-64 lowercase alphanumeric/._:- characters (no delimiters)."
        )
    return event_type


def _compute_hash(
    prev_hash: str,
    timestamp_iso: str,
    user_id: int | None,
    event_type: str,
    details_json: str,
) -> str:
    """Compute the SHA-256 chain hash for one entry (backwards-compatible with existing DB rows)."""
    payload = "|".join(
        [
            prev_hash,
            timestamp_iso,
            "" if user_id is None else str(user_id),
            event_type,
            details_json,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def log_event(
    event_type: str,
    user_id: int | None = None,
    details: dict | None = None,
    *,
    commit: bool = False,
) -> AuditLog:
    """Append a new hash-chained audit entry.

    When commit=False (default), the entry joins the caller's surrounding transaction
    so it commits or rolls back atomically with the security action.
    When commit=True, the tail read, hash, insert, and commit execute atomically under
    _AUDIT_LOCK with bounded retry on IntegrityError.
    """
    clean_event = _validate_event_type(event_type)
    details_json = _canonical_json(details)
    timestamp = _normalize_timestamp(datetime.now(timezone.utc))
    ip = request.remote_addr if has_request_context() else None

    attempts = _MAX_COMMIT_RETRIES if commit else 1
    last_exc: Exception | None = None
    for _ in range(attempts):
        with _AUDIT_LOCK:
            last = db.session.execute(
                db.select(AuditLog).order_by(AuditLog.id.desc()).limit(1)
            ).scalars().first()
            prev_hash = last.entry_hash if last else _GENESIS
            entry_hash = _compute_hash(
                prev_hash, timestamp.isoformat(), user_id, clean_event, details_json
            )
            entry = AuditLog(
                timestamp=timestamp,
                user_id=user_id,
                event_type=clean_event,
                ip_address=ip,
                details=details_json,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            db.session.add(entry)
            try:
                db.session.flush()
                if commit:
                    db.session.commit()
                return entry
            except IntegrityError as exc:
                last_exc = exc
                if not commit:
                    raise
                db.session.rollback()
                logger.warning("Audit chain write contention on event=%s; retrying.", clean_event)

    logger.error("Failed to append audit event=%s after %d attempts.", clean_event, attempts)
    assert last_exc is not None
    raise last_exc


def verify_chain_detailed() -> dict:
    """Verify hash linkage, format, and integrity across every row without exposing row details."""
    prev_hash = _GENESIS
    checked = 0
    rows = db.session.execute(db.select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    if not rows:
        return {
            "ok": True,
            "checked_count": 0,
            "first_bad_id": None,
            "failure_type": None,
            "message": "Audit log is empty; chain intact.",
        }

    for row in rows:
        checked += 1
        if not isinstance(row.prev_hash, str) or not _HEX64_RE.fullmatch(row.prev_hash):
            return {
                "ok": False,
                "checked_count": checked,
                "first_bad_id": row.id,
                "failure_type": "invalid_hash_format",
                "message": f"Chain broken at entry id {row.id}: invalid previous hash format.",
            }
        if not isinstance(row.entry_hash, str) or not _HEX64_RE.fullmatch(row.entry_hash):
            return {
                "ok": False,
                "checked_count": checked,
                "first_bad_id": row.id,
                "failure_type": "invalid_hash_format",
                "message": f"Chain broken at entry id {row.id}: invalid entry hash format.",
            }
        if not isinstance(row.timestamp, datetime):
            return {
                "ok": False,
                "checked_count": checked,
                "first_bad_id": row.id,
                "failure_type": "malformed_timestamp",
                "message": f"Chain broken at entry id {row.id}: malformed timestamp.",
            }
        if not isinstance(row.event_type, str) or not _EVENT_TYPE_RE.fullmatch(row.event_type):
            return {
                "ok": False,
                "checked_count": checked,
                "first_bad_id": row.id,
                "failure_type": "malformed_event",
                "message": f"Chain broken at entry id {row.id}: malformed event type.",
            }

        raw_details = row.details if row.details is not None else "{}"
        if not isinstance(raw_details, str):
            return {
                "ok": False,
                "checked_count": checked,
                "first_bad_id": row.id,
                "failure_type": "malformed_details",
                "message": f"Chain broken at entry id {row.id}: malformed details payload.",
            }
        try:
            parsed_details = json.loads(raw_details)
        except ValueError:
            return {
                "ok": False,
                "checked_count": checked,
                "first_bad_id": row.id,
                "failure_type": "malformed_details",
                "message": f"Chain broken at entry id {row.id}: malformed details JSON.",
            }
        if not isinstance(parsed_details, dict):
            return {
                "ok": False,
                "checked_count": checked,
                "first_bad_id": row.id,
                "failure_type": "malformed_details",
                "message": f"Chain broken at entry id {row.id}: details JSON must be an object.",
            }

        if row.prev_hash != prev_hash:
            return {
                "ok": False,
                "checked_count": checked,
                "first_bad_id": row.id,
                "failure_type": "prev_hash_mismatch",
                "message": f"Chain broken at entry id {row.id}: previous hash mismatch (possible deletion, insertion, or reordering).",
            }

        ts_utc = _normalize_timestamp(row.timestamp)
        recomputed = _compute_hash(
            prev_hash,
            ts_utc.isoformat(),
            row.user_id,
            row.event_type,
            raw_details,
        )
        if row.entry_hash != recomputed:
            return {
                "ok": False,
                "checked_count": checked,
                "first_bad_id": row.id,
                "failure_type": "entry_hash_mismatch",
                "message": f"Chain broken at entry id {row.id}: entry hash mismatch (possible modification).",
            }
        prev_hash = row.entry_hash

    return {
        "ok": True,
        "checked_count": checked,
        "first_bad_id": None,
        "failure_type": None,
        "message": f"Chain intact ({checked} entries verified).",
    }


def verify_chain() -> tuple[bool, int | None]:
    """Backwards-compatible wrapper returning (ok, first_bad_id)."""
    report = verify_chain_detailed()
    return report["ok"], report["first_bad_id"]