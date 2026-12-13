"""Routes for the live firewall panel and gateway."""
from flask import Blueprint, render_template, flash, redirect, url_for, request
from flask_login import login_required, current_user
from ..extensions import db
from ..models import RegisteredModel, LiveEvent
from ..audit.service import log_event
from .service import get_setting, set_setting
from .forms import SettingsForm, GatewayLoginForm, GatewaySearchForm
from .gateway import handle_request
from ..extensions import db, limiter

bp = Blueprint("live", __name__)

@bp.get("/live")
@login_required
def index():
    models = db.session.execute(db.select(RegisteredModel).filter_by(status="active")).scalars().all()
    
    settings_form = SettingsForm()
    settings_form.model_id.choices = [(0, "None")] + [(m.id, f"{m.name} v{m.version}") for m in models]
    
    # Load current settings
    model_id = int(get_setting("live_model_id", "0"))
    settings_form.model_id.data = model_id
    settings_form.threshold.data = float(get_setting("live_threshold", "0.5"))
    settings_form.firewall_on.data = get_setting("live_firewall_on", "true") == "true"
    
    recent_events = db.session.execute(
        db.select(LiveEvent).order_by(LiveEvent.id.desc()).limit(20)
    ).scalars().all()

    return render_template(
        "live/index.html",
        settings_form=settings_form,
        login_form=GatewayLoginForm(),
        search_form=GatewaySearchForm(),
        events=recent_events,
        active_model=db.session.get(RegisteredModel, model_id) if model_id else None,
        firewall_on=get_setting("live_firewall_on", "true") == "true"
    )


@bp.post("/live/settings")
@login_required
def update_settings():
    models = db.session.execute(db.select(RegisteredModel).filter_by(status="active")).scalars().all()
    form = SettingsForm()
    form.model_id.choices = [(0, "None")] + [(m.id, f"{m.name} v{m.version}") for m in models]
    
    if form.validate_on_submit():
        set_setting("live_model_id", form.model_id.data)
        set_setting("live_threshold", form.threshold.data)
        set_setting("live_firewall_on", str(form.firewall_on.data).lower())
        db.session.commit()
        log_event("live_mode_changed", user_id=current_user.id)
        flash("Settings saved.", "success")
    return redirect(url_for("live.index"))


@bp.route("/gateway/login", methods=["POST"])
@limiter.limit("60 per minute")
def gateway_login():
    form = GatewayLoginForm()
    if form.validate_on_submit():
        params = {"username": form.username.data, "password": form.password.data}
        result = handle_request("login", params, current_user.id)
        return render_template("live/index.html", result=result, result_endpoint="login", **get_page_context())
    return redirect(url_for("live.index"))


@bp.route("/gateway/search", methods=["POST"])
@limiter.limit("60 per minute")
def gateway_search():
    form = GatewaySearchForm()
    if form.validate_on_submit():
        params = {"q": form.q.data}
        result = handle_request("search", params, current_user.id)
        return render_template("live/index.html", result=result, result_endpoint="search", **get_page_context())
    return redirect(url_for("live.index"))

def get_page_context():
    """Re-fetch settings and events for rendering after a gateway post."""
    models = db.session.execute(db.select(RegisteredModel).filter_by(status="active")).scalars().all()
    settings_form = SettingsForm()
    settings_form.model_id.choices = [(0, "None")] + [(m.id, f"{m.name} v{m.version}") for m in models]
    
    model_id = int(get_setting("live_model_id", "0"))
    settings_form.model_id.data = model_id
    settings_form.threshold.data = float(get_setting("live_threshold", "0.5"))
    settings_form.firewall_on.data = get_setting("live_firewall_on", "true") == "true"
    
    recent_events = db.session.execute(db.select(LiveEvent).order_by(LiveEvent.id.desc()).limit(20)).scalars().all()

    return {
        "settings_form": settings_form,
        "login_form": GatewayLoginForm(),
        "search_form": GatewaySearchForm(),
        "events": recent_events,
        "active_model": db.session.get(RegisteredModel, model_id) if model_id else None,
        "firewall_on": get_setting("live_firewall_on", "true") == "true"
    }