from flask import Blueprint, jsonify, request, session
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from backend.database import db
from backend.extensions import limiter
from backend.models import User
from backend.services.auth_service import (
    create_and_send_reset_token,
    get_or_create_csrf_token,
    hash_password,
    is_smtp_configured,
    reset_password_with_token,
    validate_csrf_token,
    verify_password,
)
from backend.services.validation import is_valid_email, validate_password_strength

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/api/csrf-token", methods=["GET"])
def get_csrf_token():
    return jsonify({"csrf_token": get_or_create_csrf_token()}), 200


@auth_bp.route("/api/auth/me", methods=["GET"])
def auth_me():
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"authenticated": False, "csrf_token": get_or_create_csrf_token()}), 401
    user = db.session.get(User, user_id)
    if not user:
        session.clear()
        return jsonify({"authenticated": False, "csrf_token": get_or_create_csrf_token()}), 401
    return jsonify({
        "authenticated": True,
        "user": user.to_dict(),
        "csrf_token": get_or_create_csrf_token(),
    }), 200


@auth_bp.route("/api/register", methods=["POST"])
@limiter.limit("15 per minute")
def register():
    if not validate_csrf_token(request.headers.get("X-CSRF-Token")):
        return jsonify({"error": "Invalid or missing CSRF token."}), 403

    data = request.get_json(silent=True) or {}
    full_name = (data.get("full_name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    phone = (data.get("phone") or "").strip()
    password = data.get("password") or ""
    confirm_password = data.get("confirm_password") or ""
    accepted_terms = bool(data.get("terms"))

    if not full_name or len(full_name) < 2 or len(full_name) > 120:
        return jsonify({"error": "Full name must be between 2 and 120 characters."}), 400
    if not is_valid_email(email):
        return jsonify({"error": "Please enter a valid email address."}), 400
    if phone and len(phone) > 30:
        return jsonify({"error": "Phone number must be 30 characters or fewer."}), 400

    ok_pw, pw_msg = validate_password_strength(password)
    if not ok_pw:
        return jsonify({"error": pw_msg}), 400
    if password != confirm_password:
        return jsonify({"error": "Passwords do not match."}), 400
    if not accepted_terms:
        return jsonify({"error": "You must agree to the terms and privacy notice."}), 400

    try:
        existing = User.query.filter_by(email=email).first()
        if existing:
            return jsonify({"error": "An account with this email already exists."}), 409

        user = User(
            full_name=full_name,
            email=email,
            phone=phone or None,
            password_hash=hash_password(password),
        )
        db.session.add(user)
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "An account with this email already exists."}), 409
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Database error while creating your account."}), 500

    return jsonify({
        "message": "Account created successfully! Redirecting to login...",
        "user": user.to_dict(),
    }), 201


@auth_bp.route("/api/login", methods=["POST"])
@limiter.limit("10 per minute")
def login():
    if not validate_csrf_token(request.headers.get("X-CSRF-Token")):
        return jsonify({"error": "Invalid or missing CSRF token."}), 403

    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    remember_me = bool(data.get("remember_me"))

    if not is_valid_email(email) or not password:
        return jsonify({"error": "Please enter both a valid email and password."}), 400

    try:
        user = User.query.filter_by(email=email).first()
    except SQLAlchemyError:
        return jsonify({"error": "Database error during sign-in."}), 500

    if not user or not verify_password(user.password_hash, password):
        return jsonify({"error": "Invalid email or password."}), 401

    session.clear()
    session["user_id"] = user.id
    session.permanent = remember_me
    new_csrf = get_or_create_csrf_token()

    return jsonify({
        "message": "Signed in successfully.",
        "user": user.to_dict(),
        "csrf_token": new_csrf,
    }), 200


@auth_bp.route("/api/logout", methods=["POST"])
def logout():
    if not validate_csrf_token(request.headers.get("X-CSRF-Token")):
        return jsonify({"error": "Invalid or missing CSRF token."}), 403

    session.clear()
    new_csrf = get_or_create_csrf_token()
    return jsonify({"message": "Logged out successfully.", "csrf_token": new_csrf}), 200


@auth_bp.route("/api/forgot-password", methods=["POST"])
@limiter.limit("5 per minute")
def forgot_password():
    if not validate_csrf_token(request.headers.get("X-CSRF-Token")):
        return jsonify({"error": "Invalid or missing CSRF token."}), 403

    if not is_smtp_configured():
        return jsonify({
            "error": (
                "SMTP is not configured on this server (SMTP_HOST is blank in .env). "
                "Password reset emails cannot be sent until SMTP settings are provided."
            ),
            "smtp_configured": False,
        }), 503

    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    if not is_valid_email(email):
        return jsonify({"error": "Please enter a valid email address."}), 400

    try:
        user = User.query.filter_by(email=email).first()
    except SQLAlchemyError:
        return jsonify({"error": "Database error processing reset request."}), 500

    if not user:
        return jsonify({
            "message": "If an account exists for that email, a password reset link has been sent."
        }), 200

    ok, msg = create_and_send_reset_token(user)
    if not ok:
        return jsonify({"error": msg}), 500

    return jsonify({"message": msg}), 200


@auth_bp.route("/api/reset-password", methods=["POST"])
@limiter.limit("10 per minute")
def reset_password():
    if not validate_csrf_token(request.headers.get("X-CSRF-Token")):
        return jsonify({"error": "Invalid or missing CSRF token."}), 403

    data = request.get_json(silent=True) or {}
    token = (data.get("token") or "").strip()
    new_password = data.get("new_password") or ""
    confirm_password = data.get("confirm_password") or ""

    if not token:
        return jsonify({"error": "Password reset token is required."}), 400
    ok_pw, pw_msg = validate_password_strength(new_password)
    if not ok_pw:
        return jsonify({"error": pw_msg}), 400
    if new_password != confirm_password:
        return jsonify({"error": "New passwords do not match."}), 400

    try:
        ok, msg = reset_password_with_token(token, new_password)
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Database error resetting password."}), 500

    if not ok:
        return jsonify({"error": msg}), 400
    return jsonify({"message": msg}), 200
