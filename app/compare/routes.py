"""Routes to compare two runs and display disagreements."""
from flask import Blueprint, render_template, request, abort, flash, redirect, url_for
from flask_login import login_required, current_user
from ..extensions import db
from ..models import TestRun, TestResult
from ..results.metrics import compute_metrics, breakdown_by

bp = Blueprint("compare", __name__)


@bp.get("/compare")
@login_required
def index():
    # Get all completed runs for the dropdown
    stmt = db.select(TestRun).filter_by(status="done").order_by(TestRun.id.desc())
    if current_user.role != "admin":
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
    
    if not run_a or not run_b:
        abort(404)
        
    # Ownership check
    if current_user.role != "admin" and (run_a.user_id != current_user.id or run_b.user_id != current_user.id):
        abort(404)

    # Suite check
    if run_a.suite_id != run_b.suite_id or run_a.suite.sha256 != run_b.suite.sha256:
        flash("Cannot compare runs from different test suites.", "error")
        return render_template("compare/index.html", runs=runs, run_a=None, run_b=None)

    # Fetch results
    res_a = db.session.execute(db.select(TestResult).filter_by(run_id=run_a.id)).scalars().all()
    res_b = db.session.execute(db.select(TestResult).filter_by(run_id=run_b.id)).scalars().all()

    # Dict mapping sample_id -> TestResult
    map_a = {r.sample_id: r for r in res_a}
    map_b = {r.sample_id: r for r in res_b}

    # Calculate metrics
    y_true_a = [r.sample.label for r in res_a]
    scores_a = [r.score for r in res_a]
    m_a = compute_metrics(y_true_a, scores_a, run_a.threshold, [])

    y_true_b = [r.sample.label for r in res_b]
    scores_b = [r.score for r in res_b]
    m_b = compute_metrics(y_true_b, scores_b, run_b.threshold, [])

    # Breakdown by category
    cat_a = {x["key"]: x for x in breakdown_by(res_a, "category")}
    cat_b = {x["key"]: x for x in breakdown_by(res_b, "category")}
    
    categories = sorted(list(set(cat_a.keys()) | set(cat_b.keys())))
    by_category = []
    for c in categories:
        by_category.append({
            "key": c,
            "a_recall": cat_a.get(c, {}).get("recall"),
            "b_recall": cat_b.get(c, {}).get("recall"),
        })

    # Find disagreements
    disagreements = []
    for sample_id, r_a in map_a.items():
        r_b = map_b.get(sample_id)
        if not r_b:
            continue
        
        # Did one predict 1 and the other 0?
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
        disagreements=disagreements
    )