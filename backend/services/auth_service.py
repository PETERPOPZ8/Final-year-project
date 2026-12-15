import hashlib
import hmac
import secrets
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from flask import current_app, session
from werkzeug.security import check_password_hash, generate_password_hash

from backend.database import db
from backend.models import PasswordResetToken, User


def hash_password(password: str) -> str:
    return generate_password_hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    return check_password_hash(password_hash, password)


def get_or_create_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def validate_csrf_token(provided_token: str | None) -> bool:
    expected = session.get("csrf_token")
    if not expected or not provided_token:
        return False
    return hmac.compare_digest(str(expected), str(provided_token))


def _hash_reset_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def is_smtp_configured() -> bool:
    return bool(current_app.config.get("SMTP_HOST"))


def create_and_send_reset_token(user: User) -> tuple[bool, str]:
    """Create a single-use expiring reset token and send via SMTP if configured."""
    if not is_smtp_configured():
        return (
            False,
            "SMTP is not configured on the server (.env SMTP_HOST is empty). "
            "Password reset emails cannot be sent until SMTP settings are configured.",
        )

    raw_token = secrets.token_urlsafe(32)
    token_hash = _hash_reset_token(raw_token)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=30)

    # Invalidate previous unused tokens for this user
    PasswordResetToken.query.filter(
        PasswordResetToken.user_id == user.id,
        PasswordResetToken.used_at.is_(None),
    ).update({"used_at": now})

    record = PasswordResetToken(
        user_id=user.id,
        token_hash=token_hash,
        expires_at=expires_at,
    )
    db.session.add(record)
    db.session.commit()

    base_url = current_app.config.get("APP_BASE_URL", "http://127.0.0.1:5000")
    reset_link = f"{base_url}/login.html?reset_token={raw_token}"

    msg = EmailMessage()
    msg["Subject"] = "ScamShield AI - Password Reset Request"
    msg["From"] = current_app.config.get("SMTP_FROM", "no-reply@scamshield.local")
    msg["To"] = user.email
    msg.set_content(
        f"Hello {user.full_name},\n\n"
        f"Use the single-use link below to reset your ScamShield AI password (valid for 30 minutes):\n"
        f"{reset_link}\n\n"
        f"If you did not request this reset, you can ignore this message.\n"
    )

    host = current_app.config["SMTP_HOST"]
    port = current_app.config["SMTP_PORT"]
    smtp_user = current_app.config.get("SMTP_USER", "")
    smtp_pass = current_app.config.get("SMTP_PASSWORD", "")
    use_tls = current_app.config.get("SMTP_USE_TLS", True)

    try:
        with smtplib.SMTP(host, port, timeout=15) as server:
            if use_tls:
                server.starttls()
            if smtp_user and smtp_pass:
                server.login(smtp_user, smtp_pass)
            server.send_message(msg)
        return True, "A password reset link has been sent to your email address."
    except Exception as exc:
        # Roll back unused token if SMTP delivery failed
        db.session.delete(record)
        db.session.commit()
        return False, f"Failed to send password reset email via SMTP ({exc.__class__.__name__})."


def reset_password_with_token(raw_token: str, new_password: str) -> tuple[bool, str]:
    token_hash = _hash_reset_token(raw_token.strip())
    record = PasswordResetToken.query.filter_by(token_hash=token_hash).first()
    if not record:
        return False, "Invalid or unknown password reset token."
    if record.used_at is not None:
        return False, "This password reset token has already been used."

    now = datetime.now(timezone.utc)
    expires_at = record.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= now:
        return False, "This password reset token has expired."

    user = db.session.get(User, record.user_id)
    if not user:
        return False, "Associated user account no longer exists."

    user.password_hash = hash_password(new_password)
    record.used_at = now
    db.session.commit()
    return True, "Password has been reset successfully. You may now log in."
