"""Browse test suites."""
from flask import Blueprint, abort, render_template, request
from flask_login import login_required
from ..extensions import db
from ..models import TestSuite, SuiteSample
from .loader import get_suite_metadata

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
    raw_page = request.args.get("page", "1") or "1"
    try:
        page = max(int(raw_page), 1)
    except ValueError:
        abort(400)
    page_size = 50

    stmt = db.select(SuiteSample).filter_by(suite_id=suite.id)
    if category:
        stmt = stmt.where(SuiteSample.category == category)
    if level:
        try:
            stmt = stmt.where(SuiteSample.obfuscation_level == int(level))
        except ValueError:
            abort(400)
    if label:
        try:
            parsed_label = int(label)
        except ValueError:
            abort(400)
        if parsed_label not in (0, 1):
            abort(400)
        stmt = stmt.where(SuiteSample.label == parsed_label)

    total = db.session.execute(db.select(db.func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.session.execute(stmt.order_by(SuiteSample.id).limit(page_size).offset((page-1)*page_size)).scalars().all()

    metadata = get_suite_metadata(suite)
    categories = sorted(metadata["categories"].keys())

    return render_template(
        "suites/detail.html",
        suite=suite,
        samples=rows,
        page=page,
        page_size=page_size,
        total=total,
        categories=categories,
        metadata=metadata,
        selected_category=category,
        selected_level=level,
        selected_label=label,
    )