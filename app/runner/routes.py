"""Routes for starting and viewing test runs."""
from flask import Blueprint, render_template, redirect, url_for, flash, jsonify, abort
from flask_login import login_required, current_user
from ..extensions import db
from ..models import TestRun, RegisteredModel, TestSuite
from ..auth.policy import can, evaluate_policy
from .forms import NewRunForm
from .service import cancel_run, start_run

bp = Blueprint("runner", __name__)


@bp.get("/runs")
@login_required
def list_runs():
    stmt = db.select(TestRun).order_by(TestRun.id.desc())
    if not can(current_user, "run.view_all"):
        stmt = stmt.where(TestRun.user_id == current_user.id)
    runs = db.session.execute(stmt).scalars().all()
    return render_template("runs/list.html", runs=runs)


@bp.route("/runs/new", methods=["GET", "POST"])
@login_required
def new_run():
    decision = evaluate_policy(current_user, "run.create")
    if not decision.allowed:
        abort(decision.status_code)

    models = db.session.execute(db.select(RegisteredModel).filter_by(status="active")).scalars().all()
    suites = db.session.execute(db.select(TestSuite)).scalars().all()

    if not models or not suites:
        flash("You need at least one active model and one loaded suite to start a run.", "warning")
        return redirect(url_for("runner.list_runs"))

    form = NewRunForm()
    form.model_id.choices = [(m.id, f"{m.name} v{m.version}") for m in models]
    form.suite_id.choices = [(s.id, f"{s.name} v{s.version} ({s.n_samples} samples)") for s in suites]

    if form.validate_on_submit():
        try:
            run = start_run(
                user=current_user,
                model_id=form.model_id.data,
                suite_id=form.suite_id.data,
                threshold=form.threshold.data,
                sample_limit=form.sample_limit.data,
            )
        except PermissionError:
            abort(403)
        except ValueError as exc:
            flash(str(exc), "error")
            return render_template("runs/new.html", form=form), 400
        flash("Run started.", "success")
        return redirect(url_for("runner.detail", run_id=run.id))

    return render_template("runs/new.html", form=form)


@bp.get("/runs/<int:run_id>")
@login_required
def detail(run_id: int):
    run = db.session.get(TestRun, run_id)
    decision = evaluate_policy(current_user, "run.view", run)
    if not decision.allowed:
        abort(decision.status_code)

    # If the run is already finished, go straight to the dashboard!
    if run.status == "done":
        return redirect(url_for("results.dashboard", run_id=run.id))

    # Otherwise, show the progress bar page
    return render_template("runs/detail.html", run=run)


@bp.get("/runs/<int:run_id>/status")
@login_required
def status(run_id: int):
    run = db.session.get(TestRun, run_id)
    decision = evaluate_policy(current_user, "run.view", run)
    if not decision.allowed:
        abort(decision.status_code)

    return jsonify({
        "status": run.status,
        "n_done": run.n_done,
        "n_total": run.n_total,
        "error": run.error_message
    })


@bp.post("/runs/<int:run_id>/cancel")
@login_required
def cancel(run_id: int):
    try:
        cancel_run(current_user, run_id)
    except PermissionError:
        abort(404)
    except ValueError as exc:
        flash(str(exc), "warning")
        return redirect(url_for("runner.detail", run_id=run_id))
    flash("Run cancelled.", "info")
    return redirect(url_for("runner.detail", run_id=run_id))