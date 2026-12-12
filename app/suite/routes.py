"""Browse test suites."""
from flask import Blueprint, render_template, request
from flask_login import login_required
from ..extensions import db
from ..models import TestSuite, SuiteSample

bp = Blueprint("suite", __name__)


@bp.get("/suites")
@login_required
def list_suites():
    suites = db.session.execute(db.select(TestSuite).order_by(TestSuite.id.desc())).scalars().all()
    return render_template("suites/list.html", suites=suites)


@bp.get("/suites/<int:suite_id>")
@login_required
def detail(suite_id: int):
    suite = db.session.get(TestSuite, suite_id)
    if not suite:
        return "Suite not found", 404
        
    category = request.args.get("category", "")
    level = request.args.get("level", "")
    label = request.args.get("label", "")
    page = max(int(request.args.get("page", "1") or "1"), 1)
    page_size = 50

    stmt = db.select(SuiteSample).filter_by(suite_id=suite.id)
    if category:
        stmt = stmt.where(SuiteSample.category == category)
    if level:
        stmt = stmt.where(SuiteSample.obfuscation_level == int(level))
    if label:
        stmt = stmt.where(SuiteSample.label == int(label))

    total = db.session.execute(db.select(db.func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.session.execute(stmt.order_by(SuiteSample.id).limit(page_size).offset((page-1)*page_size)).scalars().all()

    # Get distinct categories for the filter dropdown
    categories = [r[0] for r in db.session.execute(
        db.select(SuiteSample.category).filter_by(suite_id=suite.id).distinct().order_by(SuiteSample.category)
    )]

    return render_template(
        "suites/detail.html",
        suite=suite,
        samples=rows,
        page=page,
        page_size=page_size,
        total=total,
        categories=categories,
        selected_category=category,
        selected_level=level,
        selected_label=label,
    )