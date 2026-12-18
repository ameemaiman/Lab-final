"""Admin-only routes: user list, role change, unlock, disable."""

from datetime import datetime, timezone

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..auth.decorators import role_required
from ..auth.forms import RoleChangeForm
from ..auth.policy import evaluate_policy, policy_required
from ..extensions import db
from ..models import User
from ..audit.service import log_event
bp = Blueprint("admin", __name__, url_prefix="/admin")


def _now() -> datetime:
    """Return the current UTC time."""
    return datetime.now(timezone.utc)


@bp.get("/users")
@login_required
@policy_required("user.manage")
def users_page():
    """List all users."""
    users = db.session.execute(db.select(User).order_by(User.id)).scalars().all()
    return render_template("admin/users.html", users=users, role_form=RoleChangeForm())


@bp.post("/users/<int:user_id>/role")
@login_required
@policy_required("user.manage")
def change_role(user_id: int):
    """Change another user's role."""
    form = RoleChangeForm()
    if not form.validate_on_submit():
        abort(400)
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    decision = evaluate_policy(current_user, "user.manage_target", user)
    if not decision.allowed:
        log_event(
            "admin_action_denied",
            user_id=current_user.id,
            details={"action": "role_change", "target_user_id": user.id},
            commit=True,
        )
        flash("You cannot change your own role.", "error")
        return redirect(url_for("admin.users_page"))
    from sqlalchemy.exc import SQLAlchemyError

    old_role = user.role
    user.role = form.role.data
    try:
        log_event(
            "role_changed",
            user_id=user.id,
            details={"old_role": old_role, "new_role": user.role, "actor_id": current_user.id},
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Database error while updating user role.", "error")
        return redirect(url_for("admin.users_page"))
    flash(f"Role of {user.username} changed to {user.role}.", "success")
    return redirect(url_for("admin.users_page"))


@bp.post("/users/<int:user_id>/unlock")
@login_required
@policy_required("user.manage")
def unlock_user(user_id: int):
    """Clear lockout for a user."""
    from sqlalchemy.exc import SQLAlchemyError

    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    user.locked_until = None
    user.failed_login_count = 0
    try:
        log_event("user_unlocked", user_id=user.id, details={"actor_id": current_user.id})
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Database error while unlocking user.", "error")
        return redirect(url_for("admin.users_page"))
    flash(f"{user.username} unlocked.", "success")
    return redirect(url_for("admin.users_page"))


@bp.post("/users/<int:user_id>/disable")
@login_required
@policy_required("user.manage")
def disable_user(user_id: int):
    """Deactivate a user account (cannot be yourself)."""
    from sqlalchemy.exc import SQLAlchemyError

    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    decision = evaluate_policy(current_user, "user.manage_target", user)
    if not decision.allowed:
        log_event(
            "admin_action_denied",
            user_id=current_user.id,
            details={"action": "disable_user", "target_user_id": user.id},
            commit=True,
        )
        flash("You cannot disable your own account.", "error")
        return redirect(url_for("admin.users_page"))
    user.active = False
    try:
        log_event("user_disabled", user_id=user.id, details={"actor_id": current_user.id})
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        flash("Database error while disabling user.", "error")
        return redirect(url_for("admin.users_page"))
    flash(f"{user.username} disabled.", "success")
    return redirect(url_for("admin.users_page"))