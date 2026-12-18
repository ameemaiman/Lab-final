"""Centralized RBAC and Rule-Based Access Control (policy) evaluation.

Distinction:
- Role-Based Access Control (RBAC): static permissions granted by a user's
  assigned role (``ROLE_PERMISSIONS``).
- Rule-Based Access Control: runtime conditional checks (``evaluate_policy``)
  such as authentication status, active account state, completed MFA for
  administrative actions, testing laboratory availability for Analysts,
  resource ownership checks (IDOR prevention), and self-protection rules.
"""

from dataclasses import dataclass
from functools import wraps

from flask import abort, has_request_context, request
from flask_login import current_user

from ..audit.service import log_event
from ..extensions import db
from ..models import Setting

# RBAC: role -> set of permitted actions.
ANALYST_PERMISSIONS: frozenset[str] = frozenset(
    {
        "lab.view",
        "lab.execute",
        "model.view_active",
        "suite.view",
        "run.create",
        "run.view_own",
        "firewall.view_own_events",
    }
)

ADMIN_PERMISSIONS: frozenset[str] = ANALYST_PERMISSIONS | frozenset(
    {
        "user.manage",
        "user.manage_target",
        "audit.view",
        "audit.verify",
        "model.view_all",
        "model.manage",
        "model.delete",
        "firewall.configure",
        "firewall.disable",
        "firewall.view_all_events",
        "run.view_all",
        "lab.configure",
    }
)

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "analyst": ANALYST_PERMISSIONS,
    "admin": ADMIN_PERMISSIONS,
}

# Actions requiring completed MFA when performed by an administrator.
MFA_REQUIRED_ACTIONS: frozenset[str] = frozenset(
    {
        "user.manage",
        "user.manage_target",
        "audit.view",
        "audit.verify",
        "model.manage",
        "model.delete",
        "firewall.configure",
        "firewall.disable",
        "lab.configure",
    }
)

# Actions governed by the global ``lab_enabled`` toggle for Analysts.
LAB_GATED_ACTIONS: frozenset[str] = frozenset({"lab.execute", "run.create"})


@dataclass(frozen=True)
class PolicyDecision:
    """Result of evaluating RBAC + rule-based access conditions."""

    allowed: bool
    status_code: int = 200
    reason: str = "allowed"


def is_lab_enabled() -> bool:
    """Return whether the testing laboratory is enabled for Analysts (default True)."""
    row = db.session.get(Setting, "lab_enabled")
    if row is None or row.value is None:
        return True
    return row.value.strip().lower() == "true"


def role_has_permission(role: str | None, action: str) -> bool:
    """Pure RBAC check: does ``role`` statically grant ``action``?"""
    if not role:
        return False
    return action in ROLE_PERMISSIONS.get(role, frozenset())


def evaluate_policy(
    user,
    action: str,
    resource=None,
    *,
    lab_enabled: bool | None = None,
) -> PolicyDecision:
    """Evaluate RBAC + rule-based conditions for ``user`` performing ``action``."""
    # Rule 1: Authentication and active account check.
    if user is None or not getattr(user, "is_authenticated", False):
        return PolicyDecision(False, 401, "authentication_required")
    if not getattr(user, "is_active", False):
        return PolicyDecision(False, 401, "account_inactive")

    role = getattr(user, "role", None)

    # Rule 2: Resource-scoped ownership actions (IDOR prevention).
    if action in ("run.view", "run.export"):
        if role_has_permission(role, "run.view_all"):
            return PolicyDecision(True, 200, "admin_override")
        if not role_has_permission(role, "run.view_own"):
            return PolicyDecision(False, 403, "insufficient_role")
        if resource is None or getattr(resource, "user_id", None) != getattr(user, "id", None):
            return PolicyDecision(False, 404, "not_owner")
        return PolicyDecision(True, 200, "owner")

    if action == "model.try":
        if resource is None:
            return PolicyDecision(False, 404, "model_not_found")
        if not role_has_permission(role, "model.view_all"):
            if not role_has_permission(role, "model.view_active"):
                return PolicyDecision(False, 403, "insufficient_role")
            if getattr(resource, "status", None) != "active":
                return PolicyDecision(False, 403, "model_disabled")
        return PolicyDecision(True, 200, "allowed")

    # Rule 3: Baseline RBAC permission check.
    if not role_has_permission(role, action):
        return PolicyDecision(False, 403, "insufficient_role")

    # Rule 4: Completed MFA condition for administrative / destructive actions.
    if action in MFA_REQUIRED_ACTIONS and not getattr(user, "mfa_enabled", False):
        return PolicyDecision(False, 403, "mfa_required")

    # Rule 5: Self-protection rule for user-management mutations.
    if action == "user.manage_target" and resource is not None:
        if getattr(resource, "id", None) == getattr(user, "id", None):
            return PolicyDecision(False, 403, "self_modification_forbidden")

    # Rule 6: Laboratory-enabled condition for Analysts.
    if action in LAB_GATED_ACTIONS and role != "admin":
        enabled = is_lab_enabled() if lab_enabled is None else lab_enabled
        if not enabled:
            return PolicyDecision(False, 403, "lab_disabled")

    return PolicyDecision(True, 200, "allowed")


def can(user, action: str, resource=None, *, lab_enabled: bool | None = None) -> bool:
    """Convenience boolean wrapper around ``evaluate_policy``."""
    return evaluate_policy(user, action, resource=resource, lab_enabled=lab_enabled).allowed


def _audit_denial(user, action: str, decision: PolicyDecision) -> None:
    """Record denied authorization attempts without leaking sensitive input."""
    try:
        uid = getattr(user, "id", None) if getattr(user, "is_authenticated", False) else None
        details = {"action": action, "reason": decision.reason}
        if has_request_context():
            details["path"] = request.path
            details["method"] = request.method
        log_event("access_denied", user_id=uid, details=details)
        db.session.commit()
    except Exception:
        db.session.rollback()


def policy_required(action: str):
    """Decorator enforcing centralized RBAC + rule-based policy for a route."""

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            decision = evaluate_policy(current_user, action)
            if not decision.allowed:
                _audit_denial(current_user, action, decision)
                abort(decision.status_code)
            return view(*args, **kwargs)

        return wrapped

    return decorator
