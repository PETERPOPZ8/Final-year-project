from flask import Blueprint, jsonify, request, session
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from backend.database import db
from backend.models import User
from backend.services.auth_service import (
    get_or_create_csrf_token,
    hash_password,
    validate_csrf_token,
    verify_password,
)
from backend.services.validation import is_valid_email, validate_password_strength

profile_bp = Blueprint("profile", __name__)


def _current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    return db.session.get(User, user_id)


@profile_bp.route("/api/profile", methods=["GET"])
def get_profile():
    user = _current_user()
    if not user:
        return jsonify({"error": "Authentication required."}), 401
    return jsonify({"user": user.to_dict()}), 200


@profile_bp.route("/api/profile", methods=["PUT"])
def update_profile():
    user = _current_user()
    if not user:
        return jsonify({"error": "Authentication required."}), 401
    if not validate_csrf_token(request.headers.get("X-CSRF-Token")):
        return jsonify({"error": "Invalid or missing CSRF token."}), 403

    data = request.get_json(silent=True) or {}
    full_name = (data.get("full_name") if "full_name" in data else user.full_name) or ""
    full_name = full_name.strip()
    if not full_name or len(full_name) < 2 or len(full_name) > 120:
        return jsonify({"error": "Full name must be between 2 and 120 characters."}), 400

    email = (data.get("email") if "email" in data else user.email) or ""
    email = email.strip().lower()
    if not is_valid_email(email):
        return jsonify({"error": "Please enter a valid email address."}), 400

    phone = (data.get("phone") if "phone" in data else (user.phone or "")) or ""
    phone = phone.strip()
    if len(phone) > 30:
        return jsonify({"error": "Phone number must be 30 characters or fewer."}), 400

    try:
        if email != user.email:
            other = User.query.filter(User.email == email, User.id != user.id).first()
            if other:
                return jsonify({"error": "That email address is already in use."}), 409

        user.full_name = full_name
        user.email = email
        user.phone = phone or None

        if "email_notifications" in data:
            user.email_notifications = bool(data["email_notifications"])
        if "security_alerts" in data:
            user.security_alerts = bool(data["security_alerts"])
        if "scan_notifications" in data:
            user.scan_notifications = bool(data["scan_notifications"])

        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "That email address is already in use."}), 409
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Database error updating profile."}), 500

    return jsonify({"message": "Profile updated successfully.", "user": user.to_dict()}), 200


@profile_bp.route("/api/profile/change-password", methods=["POST"])
def change_password():
    user = _current_user()
    if not user:
        return jsonify({"error": "Authentication required."}), 401
    if not validate_csrf_token(request.headers.get("X-CSRF-Token")):
        return jsonify({"error": "Invalid or missing CSRF token."}), 403

    data = request.get_json(silent=True) or {}
    current_pw = data.get("current_password") or ""
    new_pw = data.get("new_password") or ""
    confirm_pw = data.get("confirm_password") or ""

    if not current_pw or not new_pw or not confirm_pw:
        return jsonify({"error": "Please complete all password fields."}), 400
    if not verify_password(user.password_hash, current_pw):
        return jsonify({"error": "Current password is incorrect."}), 400

    ok_pw, pw_msg = validate_password_strength(new_pw)
    if not ok_pw:
        return jsonify({"error": pw_msg}), 400
    if new_pw != confirm_pw:
        return jsonify({"error": "New passwords do not match."}), 400
    if current_pw == new_pw:
        return jsonify({"error": "New password must be different from your current password."}), 400

    try:
        user.password_hash = hash_password(new_pw)
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Database error changing password."}), 500

    return jsonify({"message": "Password updated successfully."}), 200


@profile_bp.route("/api/profile", methods=["DELETE"])
def delete_account():
    user = _current_user()
    if not user:
        return jsonify({"error": "Authentication required."}), 401
    if not validate_csrf_token(request.headers.get("X-CSRF-Token")):
        return jsonify({"error": "Invalid or missing CSRF token."}), 403

    data = request.get_json(silent=True) or {}
    password = data.get("password") or ""
    confirmation = (data.get("confirmation") or "").strip().upper()

    if confirmation != "DELETE":
        return jsonify({"error": "Type DELETE to confirm permanent account deletion."}), 400
    if not password or not verify_password(user.password_hash, password):
        return jsonify({"error": "Password confirmation failed."}), 400

    try:
        db.session.delete(user)
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Database error deleting account."}), 500

    session.clear()
    new_csrf = get_or_create_csrf_token()
    return jsonify({
        "message": "Your account and scan history have been permanently deleted.",
        "csrf_token": new_csrf,
    }), 200
