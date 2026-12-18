"""Role-based and policy-based access decorators."""

from functools import wraps

from flask import abort
from flask_login import current_user

from .policy import policy_required


def role_required(role: str):
    """Allow only authenticated, active users whose role matches ``role``."""

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated or not getattr(current_user, "is_active", False):
                abort(401)
            if getattr(current_user, "role", None) != role:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


__all__ = ["role_required", "policy_required"]