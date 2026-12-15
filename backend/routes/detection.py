from flask import Blueprint, jsonify, request, session

from backend.database import db
from backend.extensions import limiter
from backend.models import User
from backend.services.auth_service import validate_csrf_token
from backend.services.detection_service import (
    analyze_email,
    analyze_file_metadata,
    analyze_message,
    analyze_url,
)

detection_bp = Blueprint("detection", __name__)


def _require_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    return db.session.get(User, user_id)


@detection_bp.route("/api/detect/url", methods=["POST"])
@limiter.limit("30 per minute")
def detect_url():
    user = _require_user()
    if not user:
        return jsonify({"error": "Authentication required."}), 401
    if not validate_csrf_token(request.headers.get("X-CSRF-Token")):
        return jsonify({"error": "Invalid or missing CSRF token."}), 403

    data = request.get_json(silent=True) or {}
    payload, status = analyze_url(user.id, data.get("url", ""))
    return jsonify(payload), status


@detection_bp.route("/api/detect/message", methods=["POST"])
@limiter.limit("30 per minute")
def detect_message():
    user = _require_user()
    if not user:
        return jsonify({"error": "Authentication required."}), 401
    if not validate_csrf_token(request.headers.get("X-CSRF-Token")):
        return jsonify({"error": "Invalid or missing CSRF token."}), 403

    data = request.get_json(silent=True) or {}
    payload, status = analyze_message(user.id, data.get("message", ""))
    return jsonify(payload), status


@detection_bp.route("/api/detect/email", methods=["POST"])
@limiter.limit("30 per minute")
def detect_email():
    user = _require_user()
    if not user:
        return jsonify({"error": "Authentication required."}), 401
    if not validate_csrf_token(request.headers.get("X-CSRF-Token")):
        return jsonify({"error": "Invalid or missing CSRF token."}), 403

    data = request.get_json(silent=True) or {}
    payload, status = analyze_email(
        user.id,
        data.get("sender", ""),
        data.get("subject", ""),
        data.get("body", ""),
    )
    return jsonify(payload), status


@detection_bp.route("/api/detect/file", methods=["POST"])
@limiter.limit("30 per minute")
def detect_file():
    user = _require_user()
    if not user:
        return jsonify({"error": "Authentication required."}), 401
    if not validate_csrf_token(request.headers.get("X-CSRF-Token")):
        return jsonify({"error": "Invalid or missing CSRF token."}), 403

    data = request.get_json(silent=True) or {}
    payload, status = analyze_file_metadata(
        user.id,
        data.get("filename", ""),
        data.get("file_size", 0),
        data.get("mime_type", ""),
    )
    return jsonify(payload), status
