"""Role-based access decorators."""

from functools import wraps

from flask import abort
from flask_login import current_user


def role_required(role: str):
    """Allow only users whose role matches `role`. Deny by default."""

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                abort(401)
            if getattr(current_user, "role", None) != role:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator