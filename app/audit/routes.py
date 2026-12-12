"""Admin-only audit log viewer and verifier."""

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import login_required

from ..auth.decorators import role_required
from ..extensions import db
from ..models import AuditLog, User
from .service import verify_chain

bp = Blueprint("audit", __name__, url_prefix="/admin/audit")

PAGE_SIZE = 50


@bp.get("")
@login_required
@role_required("admin")
def list_events():
    """List audit events newest-first with optional event_type filter."""
    event_type = (request.args.get("event_type") or "").strip()
    try:
        page = max(int(request.args.get("page", "1") or "1"), 1)
    except ValueError:
        page = 1

    stmt = db.select(AuditLog).order_by(AuditLog.id.desc())
    if event_type:
        stmt = stmt.where(AuditLog.event_type == event_type)

    total = db.session.execute(
        db.select(db.func.count()).select_from(stmt.subquery())
    ).scalar_one()
    rows = db.session.execute(
        stmt.limit(PAGE_SIZE).offset((page - 1) * PAGE_SIZE)
    ).scalars().all()

    users = {u.id: u.username for u in db.session.execute(db.select(User)).scalars()}
    all_types = [
        r[0]
        for r in db.session.execute(
            db.select(AuditLog.event_type).distinct().order_by(AuditLog.event_type)
        )
    ]

    return render_template(
        "admin/audit.html",
        rows=rows,
        users=users,
        page=page,
        page_size=PAGE_SIZE,
        total=total,
        event_type=event_type,
        all_types=all_types,
        last_verified=session_last_verified(),
    )


def session_last_verified():
    """Read the last verification result from the session (None if absent)."""
    from flask import session

    return session.get("audit_last_verified")


@bp.post("/verify")
@login_required
@role_required("admin")
def verify():
    """Verify the chain and flash the result."""
    from flask import session

    ok, first_bad = verify_chain()
    session["audit_last_verified"] = {"ok": ok, "first_bad_id": first_bad}
    if ok:
        flash("Chain intact.", "success")
    else:
        flash(f"Chain broken at entry id {first_bad}.", "error")
    return redirect(url_for("audit.list_events"))