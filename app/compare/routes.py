"""Routes to compare two runs and display disagreements."""
from flask import Blueprint, render_template, request, abort, flash, redirect, url_for
from flask_login import login_required, current_user
from ..extensions import db
from ..models import TestRun, TestResult
from ..auth.policy import can, evaluate_policy
from ..results.metrics import compute_metrics, breakdown_by

bp = Blueprint("compare", __name__)


@bp.get("/compare")
@login_required
def index():
    # Get all completed runs for the dropdown
    stmt = db.select(TestRun).filter_by(status="done").order_by(TestRun.id.desc())
    if not can(current_user, "run.view_all"):
        stmt = stmt.where(TestRun.user_id == current_user.id)
    runs = db.session.execute(stmt).scalars().all()

    run_a_id = request.args.get("a", type=int)
    run_b_id = request.args.get("b", type=int)

    if not run_a_id or not run_b_id:
        return render_template("compare/index.html", runs=runs, run_a=None, run_b=None)

    if run_a_id == run_b_id:
        flash("Please select two different runs.", "warning")
        return render_template("compare/index.html", runs=runs, run_a=None, run_b=None)

    run_a = db.session.get(TestRun, run_a_id)
    run_b = db.session.get(TestRun, run_b_id)

    # Centralized ownership & RBAC check (returns 404 to prevent IDOR enumeration).
    dec_a = evaluate_policy(current_user, "run.view", run_a)
    dec_b = evaluate_policy(current_user, "run.view", run_b)
    if not dec_a.allowed or not dec_b.allowed:
        abort(404)

    # Ensure both runs finished successfully before comparing.
    if run_a.status != "done" or run_b.status != "done":
        flash("Only completed runs can be compared.", "error")
        return render_template("compare/index.html", runs=runs, run_a=None, run_b=None), 400

    # Suite check
    if run_a.suite_id != run_b.suite_id or run_a.suite.sha256 != run_b.suite.sha256:
        flash("Cannot compare runs from different test suites.", "error")
        return render_template("compare/index.html", runs=runs, run_a=None, run_b=None)

    # Fetch results and align strictly on the shared sample_id intersection.
    res_a = db.session.execute(db.select(TestResult).filter_by(run_id=run_a.id)).scalars().all()
    res_b = db.session.execute(db.select(TestResult).filter_by(run_id=run_b.id)).scalars().all()

    map_a = {r.sample_id: r for r in res_a}
    map_b = {r.sample_id: r for r in res_b}
    common_ids = sorted(set(map_a.keys()) & set(map_b.keys()))
    if not common_ids:
        flash("Selected runs have no common evaluated samples to compare.", "error")
        return render_template("compare/index.html", runs=runs, run_a=None, run_b=None), 400

    samples_matched = set(map_a.keys()) == set(map_b.keys())
    if not samples_matched:
        flash(
            f"Runs evaluated different sample subsets ({len(map_a)} vs {len(map_b)}); "
            f"metrics and disagreements are aligned on {len(common_ids)} common samples.",
            "warning",
        )

    aligned_a = [map_a[sid] for sid in common_ids]
    aligned_b = [map_b[sid] for sid in common_ids]

    # Calculate metrics using aligned samples and recorded latencies.
    y_true_a = [r.sample.label for r in aligned_a]
    scores_a = [r.score for r in aligned_a]
    lat_a = [r.latency_ms for r in aligned_a]
    m_a = compute_metrics(y_true_a, scores_a, run_a.threshold, lat_a)

    y_true_b = [r.sample.label for r in aligned_b]
    scores_b = [r.score for r in aligned_b]
    lat_b = [r.latency_ms for r in aligned_b]
    m_b = compute_metrics(y_true_b, scores_b, run_b.threshold, lat_b)

    # Breakdown by category
    cat_a = {x["key"]: x for x in breakdown_by(aligned_a, "category")}
    cat_b = {x["key"]: x for x in breakdown_by(aligned_b, "category")}

    categories = sorted(list(set(cat_a.keys()) | set(cat_b.keys())))
    by_category = []
    for c in categories:
        by_category.append({
            "key": c,
            "a_recall": cat_a.get(c, {}).get("recall"),
            "b_recall": cat_b.get(c, {}).get("recall"),
        })

    # Find disagreements on aligned samples
    disagreements = []
    for r_a, r_b in zip(aligned_a, aligned_b):
        if r_a.predicted_label != r_b.predicted_label:
            disagreements.append({
                "text": r_a.sample.text,
                "label": r_a.sample.label,
                "category": r_a.sample.category,
                "level": r_a.sample.obfuscation_level,
                "score_a": r_a.score,
                "score_b": r_b.score,
                "pred_a": r_a.predicted_label,
                "pred_b": r_b.predicted_label
            })

    return render_template(
        "compare/index.html",
        runs=runs,
        run_a=run_a,
        run_b=run_b,
        m_a=m_a,
        m_b=m_b,
        by_category=by_category,
        disagreements=disagreements,
        common_sample_count=len(common_ids),
        samples_matched=samples_matched,
        score_note="Model scores are raw adapter outputs (not guaranteed calibrated probabilities); decisions use score >= threshold.",
    )