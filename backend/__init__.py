"""Flask application factory for the Digital Threat Investigation PoC API."""

import os

from .core.errors import APIError
from .store import DataStore


_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEFAULT_FRONTEND_DIR = os.path.join(_REPO_ROOT, "Public")


def create_app(test_config=None):
    # Imported lazily so the analysis core can be used without Flask installed.
    from flask import Flask, abort, jsonify, send_from_directory

    app = Flask(__name__)
    app.config.from_mapping(
        MAX_CONTENT_LENGTH=6 * 1024 * 1024,
    )
    if test_config:
        app.config.update(test_config)
    app.json.sort_keys = False

    app.extensions["store"] = DataStore()

    # CORS for a separately-developed front end (e.g. Vite/React on another port).
    origins_env = os.environ.get("FRONTEND_ORIGINS", "*").strip() or "*"
    try:
        from flask_cors import CORS

        origins = (
            "*"
            if origins_env == "*"
            else [item.strip() for item in origins_env.split(",") if item.strip()]
        )
        CORS(app, resources={r"/api/*": {"origins": origins}})
    except ImportError:  # pragma: no cover - fallback when flask-cors is absent
        @app.after_request
        def _cors_fallback(response):
            response.headers.setdefault("Access-Control-Allow-Origin", origins_env)
            response.headers.setdefault(
                "Access-Control-Allow-Headers", "Content-Type"
            )
            response.headers.setdefault(
                "Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS"
            )
            return response

    from .api.routes import bp

    app.register_blueprint(bp)

    # Serve the PoC front end (``Public/``) from the same origin as the API.
    # Set FRONTEND_DIR to override, or FRONTEND_DISABLED=1 to turn it off.
    frontend_dir = os.environ.get("FRONTEND_DIR", _DEFAULT_FRONTEND_DIR)
    if os.environ.get("FRONTEND_DISABLED", "0") != "1" and os.path.isdir(frontend_dir):

        @app.get("/")
        def _frontend_index():
            return send_from_directory(frontend_dir, "index.html")

        @app.get("/<path:filename>")
        def _frontend_file(filename):
            # Never serve arbitrary files outside Public/ (send_from_directory
            # rejects traversal) and keep unknown API paths as JSON 404s.
            if filename.startswith("api/"):
                abort(404)
            return send_from_directory(frontend_dir, filename)

    @app.errorhandler(APIError)
    def _handle_api_error(error):
        return jsonify(error.to_dict()), error.status

    @app.errorhandler(404)
    def _handle_not_found(_error):
        return (
            jsonify(
                {
                    "error": {
                        "code": "NOT_FOUND",
                        "message": "The requested endpoint does not exist.",
                        "details": [],
                    }
                }
            ),
            404,
        )

    @app.errorhandler(405)
    def _handle_method_not_allowed(_error):
        return (
            jsonify(
                {
                    "error": {
                        "code": "METHOD_NOT_ALLOWED",
                        "message": "HTTP method is not allowed for this endpoint.",
                        "details": [],
                    }
                }
            ),
            405,
        )

    @app.errorhandler(413)
    def _handle_too_large(_error):
        return (
            jsonify(
                {
                    "error": {
                        "code": "FILE_TOO_LARGE",
                        "message": "The uploaded request exceeds the 6 MB limit.",
                        "details": [],
                    }
                }
            ),
            413,
        )

    @app.errorhandler(Exception)
    def _handle_unexpected(error):  # pragma: no cover - defensive handler
        app.logger.exception("Unhandled error: %s", error)
        return (
            jsonify(
                {
                    "error": {
                        "code": "INTERNAL_ERROR",
                        "message": "An unexpected server error occurred.",
                        "details": [],
                    }
                }
            ),
            500,
        )

    return app
