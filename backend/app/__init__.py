"""
VulnX 2.0 Flask Application Factory.
AI-Powered Compiler-Based Source Code Vulnerability Detection and Secure Code Intelligence Platform.
"""

import os
from flask import Flask, jsonify
from flask_cors import CORS

from .config import CONFIG_MAP
from .extensions import db, migrate, limiter


def create_app(config_name: str | None = None) -> Flask:
    env_name = config_name or os.environ.get("FLASK_ENV", "development")
    config_cls = CONFIG_MAP.get(env_name, CONFIG_MAP["development"])

    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    frontend_dir = os.path.join(base_dir, "frontend")
    migrations_dir = os.path.join(base_dir, "backend", "migrations")

    app = Flask(
        __name__,
        static_folder=frontend_dir,
        static_url_path="",
    )
    app.config.from_object(config_cls)

    os.makedirs(app.config["GENERATED_REPORTS_DIR"], exist_ok=True)

    CORS(app, supports_credentials=True)
    db.init_app(app)
    migrate.init_app(app, db, directory=migrations_dir)
    limiter.init_app(app)

    # Import models so SQLAlchemy / Alembic metadata is populated
    from . import models  # noqa: F401

    # Register API blueprints
    from .api.auth import auth_bp
    from .api.projects import projects_bp
    from .api.scans import scans_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(projects_bp)
    app.register_blueprint(scans_bp)

    @app.route("/")
    def serve_index():
        return app.send_static_file("index.html")

    @app.route("/api/health", methods=["GET"])
    def health_check():
        return jsonify({
            "status": "healthy",
            "version": "2.0.0",
            "database": "connected",
        })

    @app.errorhandler(404)
    def not_found(_err):
        return jsonify({"success": False, "error": "Requested resource or API endpoint not found."}), 404

    @app.errorhandler(500)
    def internal_error(_err):
        return jsonify({"success": False, "error": "Internal server error."}), 500

    @app.errorhandler(413)
    def request_entity_too_large(_err):
        return jsonify({"success": False, "error": "Payload or uploaded file exceeds size limit."}), 413

    @app.errorhandler(429)
    def ratelimit_exceeded(_err):
        return jsonify({"success": False, "error": "Rate limit exceeded. Please try again later."}), 429

    return app
