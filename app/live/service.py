"""Helpers to read and write live firewall settings."""

from ..extensions import db
from ..models import Setting


def get_setting(key: str, default: str | None = None) -> str | None:
    """Fetch a setting value by key."""
    s = db.session.get(Setting, key)
    return s.value if s else default


def set_setting(key: str, value: str) -> None:
    """Update or insert a setting."""
    s = db.session.get(Setting, key)
    if s:
        s.value = str(value)
    else:
        db.session.add(Setting(key=key, value=str(value)))