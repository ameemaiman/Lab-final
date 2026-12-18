"""Routes to display run results and metrics."""
from flask import Blueprint, render_template, abort
from flask_login import login_required, current_user
from ..extensions import db
from ..models import TestRun, TestResult
from ..auth.policy import evaluate_policy
from .metrics import compute_metrics, threshold_sweep, breakdown_by

bp = Blueprint("results", __name__)


@bp.get("/runs/<int:run_id>/results")
@login_required
def dashboard(run_id: int):
    run = db.session.get(TestRun, run_id)
    decision = evaluate_policy(current_user, "run.view", run)
    if not decision.allowed:
        abort(decision.status_code)
    if run.status != "done":
        return "Run is not complete yet.", 400

    # Fetch all results (with sample data pre-loaded)
    results = db.session.execute(
        db.select(TestResult).filter_by(run_id=run.id)
    ).scalars().all()

    y_true = [r.sample.label for r in results]
    scores = [r.score for r in results]
    latencies = [r.latency_ms for r in results]

    # 1. Overall metrics
    metrics = compute_metrics(y_true, scores, run.threshold, latencies)

    # 2. Breakdowns
    by_category = breakdown_by(results, "category")
    by_level = breakdown_by(results, "obfuscation_level")

    # 3. Threshold sweep
    sweep = threshold_sweep(y_true, scores)

    # 4. Missed attacks & False alarms
    missed = [r for r in results if r.sample.label == 1 and r.predicted_label == 0]
    false_alarms = [r for r in results if r.sample.label == 0 and r.predicted_label == 1]

    return render_template(
        "runs/results.html",
        run=run,
        metrics=metrics,
        by_category=by_category,
        by_level=by_level,
        sweep=sweep,
        missed=missed[:100],  # limit for display
        false_alarms=false_alarms[:100],
        is_sampled=run.sample_limit is not None and run.sample_limit < run.suite.n_samples,
        score_note="Model scores are raw adapter outputs (not guaranteed calibrated probabilities); decisions use score >= threshold.",
    )