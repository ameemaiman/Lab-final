"""Hash-chained audit log: write and verify events."""

import hashlib
import json
from datetime import datetime, timezone

from flask import has_request_context, request

from ..extensions import db
from ..models import AuditLog

_GENESIS = "0" * 64


def _canonical_json(details: dict | None) -> str:
    """Serialise details deterministically so hashes are reproducible."""
    if not details:
        return "{}"
    return json.dumps(details, sort_keys=True, separators=(",", ":"), default=str)


def _compute_hash(
    prev_hash: str,
    timestamp_iso: str,
    user_id: int | None,
    event_type: str,
    details_json: str,
) -> str:
    """Compute the SHA-256 chain hash for one entry."""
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


def log_event(event_type: str, user_id: int | None = None, details: dict | None = None) -> None:
    """Append a new audit entry in one transaction.

    The caller's surrounding transaction is respected: if the caller does not
    commit, the audit row rolls back with it. Call this immediately before the
    commit that finalises the action so the two stay consistent.
    """
    details_json = _canonical_json(details)
    timestamp = datetime.now(timezone.utc)

    # Read the previous entry's hash inside the same transaction.
    last = db.session.execute(
        db.select(AuditLog).order_by(AuditLog.id.desc()).limit(1)
    ).scalar_one_or_none()
    prev_hash = last.entry_hash if last else _GENESIS

    entry_hash = _compute_hash(
        prev_hash, timestamp.isoformat(), user_id, event_type, details_json
    )

    ip = request.remote_addr if has_request_context() else None

    db.session.add(
        AuditLog(
            timestamp=timestamp,
            user_id=user_id,
            event_type=event_type,
            ip_address=ip,
            details=details_json,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
    )
    db.session.flush()


def verify_chain() -> tuple[bool, int | None]:
    """Recompute every hash in order; return (ok, first_bad_id)."""
    prev_hash = _GENESIS
    rows = db.session.execute(db.select(AuditLog).order_by(AuditLog.id)).scalars()
    for row in rows:
        ts = row.timestamp
        ts_utc = ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)
        recomputed = _compute_hash(
            prev_hash,
            ts_utc.isoformat(),
            row.user_id,
            row.event_type,
            row.details or "{}",
        )
        if row.prev_hash != prev_hash or row.entry_hash != recomputed:
            return False, row.id
        prev_hash = row.entry_hash
    return True, None