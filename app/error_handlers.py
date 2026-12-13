"""Generic error handlers to prevent information leakage."""
from flask import render_template
from werkzeug.exceptions import HTTPException
import logging

logger = logging.getLogger(__name__)

def register_error_handlers(app):
    @app.errorhandler(400)
    def bad_request(e):
        return render_template("error.html", code=400, message="Bad Request"), 400

    @app.errorhandler(403)
    def forbidden(e):
        return render_template("error.html", code=403, message="Forbidden: You do not have permission."), 403

    @app.errorhandler(404)
    def not_found(e):
        return render_template("error.html", code=404, message="Page not found."), 404

    @app.errorhandler(429)
    def rate_limit_exceeded(e):
        return render_template("error.html", code=429, message="Too many requests. Please slow down."), 429

    @app.errorhandler(Exception)
    def internal_error(e):
        if isinstance(e, HTTPException):
            return e
        
        # Log the error for the admin, but show generic message to user
        logger.error(f"Unhandled exception: {e}", exc_info=True)
        return render_template("error.html", code=500, message="An internal server error occurred."), 500