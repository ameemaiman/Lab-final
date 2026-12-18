"""Helpers to read and write live firewall settings atomically."""

from dataclasses import dataclass
import math
import threading

from ..extensions import db
from ..models import Setting

_CONFIG_LOCK = threading.RLock()
_SETTING_KEYS = ("live_model_id", "live_threshold", "live_firewall_on", "lab_enabled")


@dataclass(frozen=True)
class FirewallConfigSnapshot:
    """Consistent immutable snapshot of global firewall settings for one request."""

    firewall_on: bool
    model_id: int | None
    threshold: float
    lab_enabled: bool
    config_error: str | None = None


def get_setting(key: str, default: str | None = None) -> str | None:
    """Fetch a setting value by key."""
    s = db.session.get(Setting, key)
    return s.value if s else default


def set_setting(key: str, value: object) -> None:
    """Update or insert a setting."""
    s = db.session.get(Setting, key)
    if s:
        s.value = str(value)
    else:
        db.session.add(Setting(key=key, value=str(value)))


def get_firewall_snapshot() -> FirewallConfigSnapshot:
    """Load all firewall settings together under a lock as an immutable snapshot."""
    with _CONFIG_LOCK:
        rows = db.session.execute(
            db.select(Setting).where(Setting.key.in_(_SETTING_KEYS))
        ).scalars().all()
        values = {r.key: r.value for r in rows}

    firewall_on = (values.get("live_firewall_on") or "true").strip().lower() == "true"
    lab_enabled = (values.get("lab_enabled") or "true").strip().lower() == "true"

    config_error: str | None = None
    raw_model_id = (values.get("live_model_id") or "").strip()
    model_id: int | None = None
    if raw_model_id and raw_model_id != "0":
        try:
            parsed_id = int(raw_model_id)
            if parsed_id <= 0:
                config_error = "Invalid active model configuration."
            else:
                model_id = parsed_id
        except ValueError:
            config_error = "Invalid active model configuration."

    raw_threshold = (values.get("live_threshold") or "0.5").strip()
    threshold = 0.5
    try:
        parsed_t = float(raw_threshold)
        if not math.isfinite(parsed_t) or not (0.0 <= parsed_t <= 1.0):
            config_error = config_error or "Invalid firewall threshold configuration."
        else:
            threshold = parsed_t
    except ValueError:
        config_error = config_error or "Invalid firewall threshold configuration."

    return FirewallConfigSnapshot(
        firewall_on=firewall_on,
        model_id=model_id,
        threshold=threshold,
        lab_enabled=lab_enabled,
        config_error=config_error,
    )


def update_firewall_settings(
    *,
    model_id: int,
    threshold: float,
    firewall_on: bool,
    lab_enabled: bool,
) -> FirewallConfigSnapshot:
    """Stage all firewall setting changes consistently under the config lock."""
    if isinstance(threshold, bool) or not math.isfinite(float(threshold)) or not (0.0 <= float(threshold) <= 1.0):
        raise ValueError("Threshold must be a finite number between 0.0 and 1.0.")
    if model_id < 0:
        raise ValueError("Model ID must be non-negative.")

    t = float(threshold)
    with _CONFIG_LOCK:
        set_setting("live_model_id", int(model_id))
        set_setting("live_threshold", t)
        set_setting("live_firewall_on", str(bool(firewall_on)).lower())
        set_setting("lab_enabled", str(bool(lab_enabled)).lower())
        return FirewallConfigSnapshot(
            firewall_on=bool(firewall_on),
            model_id=int(model_id) if model_id else None,
            threshold=t,
            lab_enabled=bool(lab_enabled),
        )


def commit_firewall_settings() -> None:
    """Commit staged firewall setting updates while holding the config lock."""
    with _CONFIG_LOCK:
        db.session.commit()


def rollback_firewall_settings() -> None:
    """Roll back staged firewall setting updates while holding the config lock."""
    with _CONFIG_LOCK:
        db.session.rollback()