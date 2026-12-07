"""Top-level routes: home page and health check."""

from flask import Blueprint, jsonify, render_template

bp = Blueprint("main", __name__)


@bp.get("/")
def home():
    """Render the landing page."""
    return render_template("home.html")


@bp.get("/health")
def health():
    """Liveness probe used by tests and monitoring."""
    return jsonify({"status": "ok"})
