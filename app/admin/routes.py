"""Admin-only routes: user list, role change, unlock, disable."""

from datetime import datetime, timezone

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..auth.decorators import role_required
from ..auth.forms import RoleChangeForm
from ..extensions import db
from ..models import User
from ..audit.service import log_event
bp = Blueprint("admin", __name__, url_prefix="/admin")


def _now() -> datetime:
    """Return the current UTC time."""
    return datetime.now(timezone.utc)


@bp.get("/users")
@login_required
@role_required("admin")
def users_page():
    """List all users."""
    users = db.session.execute(db.select(User).order_by(User.id)).scalars().all()
    return render_template("admin/users.html", users=users, role_form=RoleChangeForm())


@bp.post("/users/<int:user_id>/role")
@login_required
@role_required("admin")
def change_role(user_id: int):
    """Change another user's role."""
    form = RoleChangeForm()
    if not form.validate_on_submit():
        abort(400)
    if user_id == current_user.id:
        flash("You cannot change your own role.", "error")
        return redirect(url_for("admin.users_page"))
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    user.role = form.role.data
    log_event("role_changed", user_id=user.id, details={"new_role": user.role})
    db.session.commit()
    flash(f"Role of {user.username} changed to {user.role}.", "success")
    return redirect(url_for("admin.users_page"))


@bp.post("/users/<int:user_id>/unlock")
@login_required
@role_required("admin")
def unlock_user(user_id: int):
    """Clear lockout for a user."""
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    user.locked_until = None
    user.failed_login_count = 0
    log_event("user_unlocked", user_id=user.id, details={})
    db.session.commit()
    flash(f"{user.username} unlocked.", "success")
    return redirect(url_for("admin.users_page"))


@bp.post("/users/<int:user_id>/disable")
@login_required
@role_required("admin")
def disable_user(user_id: int):
    """Deactivate a user account (cannot be yourself)."""
    if user_id == current_user.id:
        flash("You cannot disable your own account.", "error")
        return redirect(url_for("admin.users_page"))
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    user.active = False
    log_event("user_disabled", user_id=user.id, details={})
    db.session.commit()
    flash(f"{user.username} disabled.", "success")
    return redirect(url_for("admin.users_page"))