from flask import Blueprint, jsonify, request, session
from sqlalchemy.exc import SQLAlchemyError

from backend.database import db
from backend.models import ContactMessage, Feedback, ScanHistory, User
from backend.services.auth_service import validate_csrf_token
from backend.services.validation import is_valid_email

feedback_bp = Blueprint("feedback", __name__)


@feedback_bp.route("/api/feedback", methods=["POST"])
def submit_feedback():
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"error": "Authentication required."}), 401

    csrf_token = request.headers.get("X-CSRF-Token")
    if not validate_csrf_token(csrf_token):
        return jsonify({"error": "Invalid or missing CSRF token."}), 403

    data = request.get_json(silent=True) or {}
    scan_id = data.get("scan_id")
    feedback_type = (data.get("feedback_type") or "").strip().lower()
    comments = (data.get("comments") or "").strip()[:1000]

    if feedback_type not in ("accurate", "false_positive", "false_negative", "other"):
        return jsonify({"error": "Invalid feedback type."}), 400

    scan = ScanHistory.query.filter_by(id=scan_id, user_id=user_id).first()
    if not scan:
        return jsonify({"error": "Scan record not found."}), 404

    try:
        fb = Feedback(
            user_id=user_id,
            scan_id=scan.id,
            feedback_type=feedback_type,
            comments=comments or None,
        )
        db.session.add(fb)
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Failed to save feedback."}), 500

    return jsonify({"message": "Thank you for your feedback."}), 201


@feedback_bp.route("/api/contact", methods=["POST"])
def submit_contact():
    csrf_token = request.headers.get("X-CSRF-Token")
    if not validate_csrf_token(csrf_token):
        return jsonify({"error": "Invalid or missing CSRF token."}), 403

    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    subject = (data.get("subject") or "").strip()
    message = (data.get("message") or "").strip()

    if not name or len(name) > 120:
        return jsonify({"error": "Please enter a valid name (1-120 characters)."}), 400
    if not is_valid_email(email):
        return jsonify({"error": "Please enter a valid email address."}), 400
    if not subject or len(subject) > 200:
        return jsonify({"error": "Please enter a subject (1-200 characters)."}), 400
    if not message or len(message) > 5000:
        return jsonify({"error": "Please enter a message (1-5000 characters)."}), 400

    try:
        entry = ContactMessage(name=name, email=email, subject=subject, message=message)
        db.session.add(entry)
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Failed to submit contact message."}), 500

    return jsonify({"message": "Message received. Thank you for contacting ScamShield AI."}), 201
