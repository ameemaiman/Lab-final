"""Routes for the live firewall panel and gateway."""
from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import selectinload

from ..audit.service import log_event
from ..auth.policy import _audit_denial, can, evaluate_policy, policy_required
from ..extensions import db, limiter
from ..models import LiveEvent, RegisteredModel
from .forms import GatewayLoginForm, GatewaySearchForm, SettingsForm
from .gateway import handle_request
from .service import (
    commit_firewall_settings,
    get_firewall_snapshot,
    rollback_firewall_settings,
    update_firewall_settings,
)

bp = Blueprint("live", __name__)


def _wants_json() -> bool:
    if request.is_json:
        return True
    best = request.accept_mimetypes.best_match(["application/json", "text/html"])
    return best == "application/json" and request.accept_mimetypes[best] > request.accept_mimetypes["text/html"]


def _scoped_live_events():
    """Return recent firewall events scoped by RBAC/ownership policy."""
    stmt = db.select(LiveEvent).options(selectinload(LiveEvent.model)).order_by(LiveEvent.id.desc())
    if not can(current_user, "firewall.view_all_events"):
        stmt = stmt.where(LiveEvent.user_id == current_user.id)
    return db.session.execute(stmt.limit(20)).scalars().all()


def get_page_context():
    """Fetch a consistent firewall snapshot and policy-scoped events for live/index.html."""
    models = db.session.execute(db.select(RegisteredModel).filter_by(status="active")).scalars().all()
    settings_form = SettingsForm()
    settings_form.model_id.choices = [(0, "None")] + [(m.id, f"{m.name} v{m.version}") for m in models]

    snap = get_firewall_snapshot()
    settings_form.model_id.data = snap.model_id or 0
    settings_form.threshold.data = snap.threshold
    settings_form.firewall_on.data = snap.firewall_on
    settings_form.lab_enabled.data = snap.lab_enabled

    return {
        "settings_form": settings_form,
        "login_form": GatewayLoginForm(),
        "search_form": GatewaySearchForm(),
        "events": _scoped_live_events(),
        "active_model": db.session.get(RegisteredModel, snap.model_id) if snap.model_id else None,
        "threshold": snap.threshold,
        "firewall_on": snap.firewall_on,
        "lab_enabled": snap.lab_enabled,
        "can_configure_firewall": can(current_user, "firewall.configure"),
        "can_view_all_events": can(current_user, "firewall.view_all_events"),
        "can_execute_lab": can(current_user, "lab.execute"),
    }


def _extract_gateway_params(endpoint: str) -> tuple[dict | None, str | None]:
    """Extract parameters from JSON, form, or query-string (for search) safely."""
    if request.is_json:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return None, "Malformed JSON payload; expected a JSON object."
        params = dict(payload)
        params.pop("csrf_token", None)
    else:
        params = {}
        # Include query-string parameters for search (and any non-CSRF form fields).
        if endpoint == "search":
            for k, v in request.args.items():
                params[k] = v
        for k, v in request.form.items():
            if k != "csrf_token":
                params[k] = v

    if endpoint == "login":
        username = params.get("username")
        password = params.get("password")
        if username is None or not str(username).strip() or password is None or not str(password):
            return None, "Both username and password are required."
        return params, None

    if endpoint == "search":
        q = params.get("q")
        if q is None or not str(q).strip():
            return None, "Search query 'q' is required."
        return params, None

    return None, "Unsupported endpoint."


def _gateway_response(endpoint: str, result: dict):
    status = int(result.get("status_code", 200))
    if _wants_json():
        return jsonify(result), status
    # Preserve HTTP 200 for browser lab rendering of allow/block/unprotected results;
    # return explicit error codes (400/413/503) when inspection could not run.
    html_status = status if result.get("verdict") == "error" else 200
    return (
        render_template("live/index.html", result=result, result_endpoint=endpoint, **get_page_context()),
        html_status,
    )


def _require_gateway_access():
    """Consistent auth + RBAC/rule-based check supporting JSON 401/403 and HTML redirect."""
    if not current_user.is_authenticated:
        if _wants_json():
            return jsonify({"verdict": "error", "message": "Authentication required."}), 401
        return None  # Let @login_required handle HTML redirect.
    decision = evaluate_policy(current_user, "lab.execute")
    if not decision.allowed:
        _audit_denial(current_user, "lab.execute", decision)
        if _wants_json():
            return jsonify({"verdict": "error", "message": "Forbidden."}), decision.status_code
        abort(decision.status_code)
    return None


@bp.get("/live")
@login_required
def index():
    return render_template("live/index.html", **get_page_context())


@bp.post("/live/settings")
@login_required
@policy_required("firewall.configure")
def update_settings():
    models = db.session.execute(db.select(RegisteredModel).filter_by(status="active")).scalars().all()
    form = SettingsForm()
    form.model_id.choices = [(0, "None")] + [(m.id, f"{m.name} v{m.version}") for m in models]

    if not form.validate_on_submit():
        flash("Invalid firewall settings.", "error")
        return render_template("live/index.html", **get_page_context()), 400

    # Explicit rule check when disabling the global firewall.
    if not form.firewall_on.data:
        decision = evaluate_policy(current_user, "firewall.disable")
        if not decision.allowed:
            abort(decision.status_code)

    selected_model_id = form.model_id.data or 0
    if selected_model_id:
        model = db.session.get(RegisteredModel, selected_model_id)
        if model is None or model.status != "active":
            flash("Selected model is not active.", "error")
            return render_template("live/index.html", **get_page_context()), 400

    lab_enabled = bool(form.lab_enabled.data)
    try:
        snap = update_firewall_settings(
            model_id=selected_model_id,
            threshold=form.threshold.data,
            firewall_on=bool(form.firewall_on.data),
            lab_enabled=lab_enabled,
        )
        log_event(
            "live_mode_changed",
            user_id=current_user.id,
            details={
                "model_id": snap.model_id or 0,
                "threshold": snap.threshold,
                "firewall_on": snap.firewall_on,
                "lab_enabled": snap.lab_enabled,
            },
        )
        commit_firewall_settings()
    except (ValueError, SQLAlchemyError):
        rollback_firewall_settings()
        flash("Failed to save firewall settings.", "error")
        return render_template("live/index.html", **get_page_context()), 400

    flash("Settings saved.", "success")
    return redirect(url_for("live.index"))


@bp.route("/gateway/login", methods=["POST"])
@limiter.limit("60 per minute")
def gateway_login():
    if not current_user.is_authenticated:
        if _wants_json():
            return jsonify({"verdict": "error", "message": "Authentication required."}), 401
        return redirect(url_for("auth.login_page"))
    denied = _require_gateway_access()
    if denied is not None:
        return denied

    params, err = _extract_gateway_params("login")
    if err:
        err_result = {"verdict": "error", "status_code": 400, "message": err, "score": None, "forwarded": False}
        if _wants_json():
            return jsonify(err_result), 400
        flash(err, "error")
        return render_template("live/index.html", result=err_result, result_endpoint="login", **get_page_context()), 400

    result = handle_request("login", params, current_user.id)
    return _gateway_response("login", result)


@bp.route("/gateway/search", methods=["POST"])
@limiter.limit("60 per minute")
def gateway_search():
    if not current_user.is_authenticated:
        if _wants_json():
            return jsonify({"verdict": "error", "message": "Authentication required."}), 401
        return redirect(url_for("auth.login_page"))
    denied = _require_gateway_access()
    if denied is not None:
        return denied

    params, err = _extract_gateway_params("search")
    if err:
        err_result = {"verdict": "error", "status_code": 400, "message": err, "score": None, "forwarded": False}
        if _wants_json():
            return jsonify(err_result), 400
        flash(err, "error")
        return render_template("live/index.html", result=err_result, result_endpoint="search", **get_page_context()), 400

    result = handle_request("search", params, current_user.id)
    return _gateway_response("search", result)