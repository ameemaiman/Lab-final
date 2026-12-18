"""Model registry views."""
import os
import time
from flask import Blueprint, abort, current_app, render_template, flash, redirect, url_for, request
from flask_login import login_required, current_user

from ..extensions import db
from ..models import RegisteredModel
from ..auth.policy import can, evaluate_policy, policy_required
from .service import (
    _cache,
    get_loaded_adapter,
    register,
    resolve_store_package,
    scan_store,
    validate_registered_model,
)
from ..audit.service import log_event
bp = Blueprint("registry", __name__)


def _validate_package_path(raw_path: str) -> str:
    """Ensure the requested model package path stays inside MODEL_STORE_DIR (blocks symlinks)."""
    return resolve_store_package(current_app.config["MODEL_STORE_DIR"], raw_path)


@bp.get("/models")
@login_required
def list_models():
    stmt = db.select(RegisteredModel).order_by(RegisteredModel.id.desc())
    if not can(current_user, "model.view_all"):
        stmt = stmt.where(RegisteredModel.status == "active")
    models = db.session.execute(stmt).scalars().all()
    return render_template("models/list.html", models=models)


@bp.get("/admin/models")
@login_required
@policy_required("model.manage")
def admin_models():
    unregistered = scan_store()
    registered = db.session.execute(db.select(RegisteredModel).order_by(RegisteredModel.id.desc())).scalars().all()
    return render_template("admin/models.html", unregistered=unregistered, registered=registered)


def _safe_registry_error(exc: Exception, store_dir: str, fallback: str) -> str:
    """Return a user-friendly error message without exposing host filesystem paths."""
    if isinstance(exc, ValueError):
        msg = str(exc)
        real_store = os.path.realpath(store_dir)
        msg = msg.replace(real_store, "<model_store>").replace(store_dir, "<model_store>")
        return msg[:200]
    return fallback


@bp.post("/admin/models/register")
@login_required
@policy_required("model.manage")
def register_model():
    raw_path = (request.form.get("path") or "").strip()
    if not raw_path:
        flash("Missing package path.", "error")
        return redirect(url_for("registry.admin_models"))
    store_dir = current_app.config["MODEL_STORE_DIR"]
    try:
        safe_path = _validate_package_path(raw_path)
        register(safe_path, current_user.id)
        flash("Model registered successfully.", "success")
    except Exception as exc:
        flash(
            f"Failed to register: {_safe_registry_error(exc, store_dir, 'Invalid or incompatible model package.')}",
            "error",
        )
    return redirect(url_for("registry.admin_models"))


@bp.post("/admin/models/<int:model_id>/disable")
@login_required
@policy_required("model.manage")
def disable_model(model_id):
    model = db.session.get(RegisteredModel, model_id)
    if model is None:
        abort(404)
    model.status = "disabled"
    log_event(
        "model_disabled",
        user_id=current_user.id,
        details={"name": model.name, "version": model.version, "reason": "admin_action"},
    )
    db.session.commit()
    flash(f"Model {model.name} disabled.", "success")
    return redirect(url_for("registry.admin_models"))


@bp.get("/models/<int:model_id>/try")
@login_required
def try_model_page(model_id):
    model = db.session.get(RegisteredModel, model_id)
    decision = evaluate_policy(current_user, "model.try", model)
    if not decision.allowed:
        abort(decision.status_code)
    if model.status != "active":
        flash(f"Model {model.name} is disabled. Enable it first to try predictions.", "warning")
        return redirect(url_for("registry.list_models"))
    return render_template("models/try.html", model=model)


@bp.post("/models/<int:model_id>/try")
@login_required
@policy_required("lab.execute")
def try_model_submit(model_id):
    model = db.session.get(RegisteredModel, model_id)
    decision = evaluate_policy(current_user, "model.try", model)
    if not decision.allowed:
        abort(decision.status_code)
    text = request.form.get("text", "")

    try:
        adapter = get_loaded_adapter(model_id)
        start = time.perf_counter()
        pred = adapter.predict(text, model.threshold)
        latency = round((time.perf_counter() - start) * 1000.0, 2)
        result = {"label": "Malicious" if pred.label == 1 else "Benign", "score": pred.score, "latency": latency}
    except Exception as exc:
        flash(
            _safe_registry_error(
                exc,
                current_app.config["MODEL_STORE_DIR"],
                "Model inference failed. Please verify the model is valid and try again.",
            ),
            "error",
        )
        result = None

    return render_template("models/try.html", model=model, text=text, result=result)


@bp.post("/admin/models/<int:model_id>/enable")
@login_required
@policy_required("model.manage")
def enable_model(model_id):
    """Re-enable a disabled model only after integrity and conformance validation."""
    model = db.session.get(RegisteredModel, model_id)
    if model is None:
        abort(404)
    try:
        resolve_store_package(current_app.config["MODEL_STORE_DIR"], model.package_path)
        adapter = validate_registered_model(model)
    except Exception as exc:
        flash(f"Cannot enable {model.name}: {exc}", "error")
        return redirect(url_for("registry.admin_models"))
    model.status = "active"
    _cache[model_id] = ((model.package_path, model.file_hashes_json), adapter)
    log_event(
        "model_enabled",
        user_id=current_user.id,
        details={"name": model.name, "version": model.version},
    )
    db.session.commit()
    flash(f"Model {model.name} enabled.", "success")
    return redirect(url_for("registry.admin_models"))


@bp.post("/admin/models/<int:model_id>/delete")
@login_required
@policy_required("model.delete")
def delete_model(model_id):
    """Permanently remove a model from the registry (files stay on disk)."""
    from sqlalchemy.exc import IntegrityError
    from ..models import LiveEvent, TestRun

    model = db.session.get(RegisteredModel, model_id)
    if model is None:
        abort(404)

    has_runs = db.session.execute(
        db.select(db.func.count()).select_from(TestRun).where(TestRun.model_id == model.id)
    ).scalar_one()
    has_events = db.session.execute(
        db.select(db.func.count()).select_from(LiveEvent).where(LiveEvent.model_id == model.id)
    ).scalar_one()
    if has_runs:
        flash(
            f"Cannot remove {model.name}: referenced by {has_runs} test run(s). Disable it instead.",
            "error",
        )
        return redirect(url_for("registry.admin_models"))

    from ..live.service import (
        _CONFIG_LOCK,
        commit_firewall_settings,
        get_setting,
        rollback_firewall_settings,
        set_setting,
    )

    name = model.name
    version = model.version
    try:
        if has_events:
            db.session.execute(
                db.update(LiveEvent).where(LiveEvent.model_id == model.id).values(model_id=None)
            )
            db.session.flush()
        cleared_active = False
        with _CONFIG_LOCK:
            if get_setting("live_model_id") == str(model.id):
                set_setting("live_model_id", 0)
                cleared_active = True
        db.session.delete(model)
        log_event(
            "model_removed",
            user_id=current_user.id,
            details={
                "name": name,
                "version": version,
                "detached_live_events": has_events,
                "cleared_live_model_setting": cleared_active,
            },
        )
        commit_firewall_settings()
    except IntegrityError:
        rollback_firewall_settings()
        flash(f"Cannot remove {name} because related records still reference it.", "error")
        return redirect(url_for("registry.admin_models"))
    # Clear it from the in-memory adapter cache so a fresh registration works
    _cache.pop(model_id, None)
    if has_events:
        flash(
            f"Model {name} removed from registry ({has_events} historical live event(s) kept with model detached). You can now re-register it.",
            "success",
        )
    else:
        flash(f"Model {name} removed from registry. You can now re-register it.", "success")
    return redirect(url_for("registry.admin_models"))