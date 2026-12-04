"""HTTP error responses for the Sprint II services."""

import sqlite3

from flask import jsonify
from werkzeug.exceptions import HTTPException


class DependencyUnavailable(RuntimeError):
    """A required dependency cannot currently answer the request."""


def register_error_handlers(app, jwt):
    def unauthorized(*_args):
        return jsonify(message="Valid authentication credentials are required"), 401

    jwt.unauthorized_loader(unauthorized)
    jwt.invalid_token_loader(unauthorized)
    jwt.expired_token_loader(unauthorized)

    @app.errorhandler(DependencyUnavailable)
    def unavailable(error):
        app.logger.warning("Dependency unavailable: %s", error)
        return jsonify(message="A required service is temporarily unavailable"), 503

    @app.errorhandler(sqlite3.OperationalError)
    def sqlite_error(error):
        code = getattr(error, "sqlite_errorcode", 0) & 0xff
        transient = (5, 6, 14)  # SQLITE_BUSY, SQLITE_LOCKED, SQLITE_CANTOPEN
        if code in transient or str(error) in {"database is locked", "unable to open database file"}:
            return unavailable(error)
        app.logger.error("Unexpected database error", exc_info=error)
        return jsonify(message="Internal server error"), 500

    @app.errorhandler(HTTPException)
    def http_error(error):
        response = error.get_response()
        response.data = app.json.dumps({"message": error.description})
        response.content_type = "application/json"
        return response

    @app.errorhandler(Exception)
    def unexpected(error):
        app.logger.error("Unexpected request error", exc_info=error)
        return jsonify(message="Internal server error"), 500
