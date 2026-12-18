"""Generate Markdown and CSV reports for runs."""
import csv
import io
from flask import Blueprint, Response, abort, request
from flask_login import login_required, current_user
from ..models import TestRun, TestResult
from ..auth.policy import evaluate_policy
from ..extensions import db
from ..results.metrics import compute_metrics
import datetime

bp = Blueprint("export", __name__)


@bp.get("/runs/<int:run_id>/export")
@login_required
def export_run(run_id: int):
    run = db.session.get(TestRun, run_id)
    decision = evaluate_policy(current_user, "run.export", run)
    if not decision.allowed:
        abort(decision.status_code)
    if run.status != "done":
        return "Run not found or not finished", 404

    fmt = request.args.get("format", "md")
    if fmt == "csv":
        return _export_csv(run)
    return _export_md(run)


def _export_csv(run):
    results = db.session.execute(db.select(TestResult).filter_by(run_id=run.id)).scalars().all()
    y_true = [r.sample.label for r in results]
    scores = [r.score for r in results]
    latencies = [r.latency_ms for r in results]
    metrics = compute_metrics(y_true, scores, run.threshold, latencies)
    sample_mode = (
        f"sampled (limit={run.sample_limit})"
        if run.sample_limit is not None and run.sample_limit < run.suite.n_samples
        else "full"
    )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Metric", "Value"])
    writer.writerow(["Model", run.model.name])
    writer.writerow(["Model Version", run.model.version])
    writer.writerow(["Suite", run.suite.name])
    writer.writerow(["Suite Version", run.suite.version])
    writer.writerow(["Sample Mode", sample_mode])
    writer.writerow(["Threshold", run.threshold])
    writer.writerow(["Score Note", "Scores are raw adapter outputs (not guaranteed calibrated probabilities); decisions use score >= threshold."])
    for k, v in metrics.items():
        writer.writerow([k, v])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename=run_{run.id}.csv"}
    )


def _export_md(run):
    results = db.session.execute(db.select(TestResult).filter_by(run_id=run.id)).scalars().all()
    y_true = [r.sample.label for r in results]
    scores = [r.score for r in results]
    latencies = [r.latency_ms for r in results]
    metrics = compute_metrics(y_true, scores, run.threshold, latencies)
    sample_mode = (
        f"sampled (limit={run.sample_limit})"
        if run.sample_limit is not None and run.sample_limit < run.suite.n_samples
        else "full"
    )

    # Safely handle missing dates
    date_str = run.finished_at.strftime('%Y-%m-%d %H:%M') if run.finished_at else "Unknown"

    md = f"# Run Report: {run.id}\n\n"
    md += f"- **Model:** {run.model.name} v{run.model.version}\n"
    md += f"- **Suite:** {run.suite.name} v{run.suite.version}\n"
    md += f"- **Sample Mode:** {sample_mode}\n"
    md += f"- **Threshold:** {run.threshold}\n"
    md += f"- **Date:** {date_str} UTC\n"
    md += "- **Score Note:** Model scores are raw adapter outputs (not guaranteed calibrated probabilities); decisions use `score >= threshold`.\n\n"
    md += "## Metrics\n\n"
    md += "| Metric | Value |\n|---|---|\n"
    for k, v in metrics.items():
        if isinstance(v, float):
            md += f"| {k} | {v:.4f} |\n"
        else:
            md += f"| {k} | {v} |\n"

    return Response(
        md,
        mimetype="text/markdown",
        headers={"Content-Disposition": f"attachment;filename=run_{run.id}.md"}
    )