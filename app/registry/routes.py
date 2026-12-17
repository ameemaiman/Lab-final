"""Model registry views."""
import time
from flask import Blueprint, render_template, flash, redirect, url_for, request
from flask_login import login_required, current_user

from ..extensions import db
from ..models import RegisteredModel
from ..auth.decorators import role_required
from .service import scan_store, register, get_loaded_adapter
from ..audit.service import log_event
bp = Blueprint("registry", __name__)


@bp.get("/models")
@login_required
def list_models():
    models = db.session.execute(db.select(RegisteredModel).order_by(RegisteredModel.id.desc())).scalars().all()
    return render_template("models/list.html", models=models)


@bp.get("/admin/models")
@login_required
@role_required("admin")
def admin_models():
    unregistered = scan_store()
    registered = db.session.execute(db.select(RegisteredModel).order_by(RegisteredModel.id.desc())).scalars().all()
    return render_template("admin/models.html", unregistered=unregistered, registered=registered)


@bp.post("/admin/models/register")
@login_required
@role_required("admin")
def register_model():
    path = request.form.get("path")
    if not path:
        flash("Missing package path.", "error")
        return redirect(url_for("registry.admin_models"))
    try:
        register(path, current_user.id)
        flash("Model registered successfully.", "success")
    except Exception as e:
        flash(f"Failed to register: {e}", "error")
    return redirect(url_for("registry.admin_models"))


@bp.post("/admin/models/<int:model_id>/disable")
@login_required
@role_required("admin")
def disable_model(model_id):
    model = db.session.get(RegisteredModel, model_id)
    if model:
        model.status = "disabled"
        db.session.commit()
        flash(f"Model {model.name} disabled.", "success")
    return redirect(url_for("registry.admin_models"))


@bp.get("/models/<int:model_id>/try")
@login_required
def try_model_page(model_id):
    model = db.session.get(RegisteredModel, model_id)
    if not model:
        flash("Model not found.", "error")
        return redirect(url_for("registry.list_models"))
    return render_template("models/try.html", model=model)


@bp.post("/models/<int:model_id>/try")
@login_required
def try_model_submit(model_id):
    model = db.session.get(RegisteredModel, model_id)
    text = request.form.get("text", "")
    
    try:
        adapter = get_loaded_adapter(model_id)
        start = time.time()
        pred = adapter.predict(text, model.threshold)
        latency = int((time.time() - start) * 1000)
        result = {"label": "Malicious" if pred.label == 1 else "Benign", "score": pred.score, "latency": latency}
    except Exception as e:
        flash(str(e), "error")
        result = None

    return render_template("models/try.html", model=model, text=text, result=result)

@bp.post("/admin/models/<int:model_id>/enable")
@login_required
@role_required("admin")
def enable_model(model_id):
    """Re-enable a disabled model."""
    model = db.session.get(RegisteredModel, model_id)
    if model:
        model.status = "active"
        db.session.commit()
        log_event("model_enabled", user_id=current_user.id, details={"name": model.name})
        flash(f"Model {model.name} enabled.", "success")
    return redirect(url_for("registry.admin_models"))


@bp.post("/admin/models/<int:model_id>/delete")
@login_required
@role_required("admin")
def delete_model(model_id):
    """Permanently remove a model from the registry (files stay on disk)."""
    model = db.session.get(RegisteredModel, model_id)
    if model:
        name = model.name
        db.session.delete(model)
        db.session.commit()
        # Clear it from the in-memory adapter cache so a fresh registration works
        from .service import _cache
        _cache.pop(model_id, None)
        log_event("model_removed", user_id=current_user.id, details={"name": name})
        flash(f"Model {name} removed from registry. You can now re-register it.", "success")
    return redirect(url_for("registry.admin_models"))