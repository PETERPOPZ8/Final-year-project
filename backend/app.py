from pathlib import Path

from flask import Flask, jsonify, redirect, send_from_directory, session

from backend.config import Config
from backend.database import check_db_health, db
from backend.extensions import limiter
from backend.models import User
from backend.routes.auth import auth_bp
from backend.routes.dashboard import dashboard_bp
from backend.routes.detection import detection_bp
from backend.routes.feedback import feedback_bp
from backend.routes.profile import profile_bp

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

PUBLIC_PAGES = {"index.html", "login.html", "register.html"}
PROTECTED_PAGES = {
    "dashboard.html",
    "url-scanner.html",
    "message-scanner.html",
    "email-scanner.html",
    "file-scanner.html",
    "detection-result.html",
    "profile-settings.html",
}

PAGE_ALIASES = {
    "url-detection.html": "/url-scanner.html",
    "message-detection.html": "/message-scanner.html",
    "email-detection.html": "/email-scanner.html",
    "result.html": "/detection-result.html",
    "profile.html": "/profile-settings.html",
}


def create_app(config_object=Config) -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config.from_object(config_object)

    db.init_app(app)
    limiter.init_app(app)

    app.register_blueprint(auth_bp)
    app.register_blueprint(detection_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(profile_bp)
    app.register_blueprint(feedback_bp)

    @app.get("/api/health")
    def health():
        ok, status = check_db_health()
        return jsonify({"status": "ok" if ok else "degraded", "database": status}), (200 if ok else 503)

    @app.get("/")
    def root_index():
        return send_from_directory(FRONTEND_DIR, "index.html")

    @app.get("/css/<path:filename>")
    def serve_css(filename: str):
        return send_from_directory(FRONTEND_DIR / "css", filename)

    @app.get("/js/<path:filename>")
    def serve_js(filename: str):
        return send_from_directory(FRONTEND_DIR / "js", filename)

    @app.get("/images/<path:filename>")
    def serve_images(filename: str):
        return send_from_directory(FRONTEND_DIR / "images", filename)

    @app.get("/<string:page_name>")
    def serve_page(page_name: str):
        if page_name in PAGE_ALIASES:
            return redirect(PAGE_ALIASES[page_name])
        if page_name in PUBLIC_PAGES:
            return send_from_directory(FRONTEND_DIR, page_name)
        if page_name in PROTECTED_PAGES:
            user_id = session.get("user_id")
            if not user_id or db.session.get(User, user_id) is None:
                session.pop("user_id", None)
                return redirect("/login.html")
            return send_from_directory(FRONTEND_DIR, page_name)
        return jsonify({"error": "Page not found."}), 404

    @app.errorhandler(429)
    def handle_rate_limit(exc):
        return jsonify({"error": "Too many requests. Please wait a moment and try again."}), 429

    @app.errorhandler(413)
    def handle_payload_too_large(exc):
        return jsonify({"error": "Request payload is too large."}), 413

    with app.app_context():
        try:
            db.create_all()
        except Exception:
            # Allow app startup even if DB isn't initialized yet; /api/health reports status
            pass

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
