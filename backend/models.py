import json
from datetime import datetime, timezone
from backend.database import db


def utcnow():
    return datetime.now(timezone.utc)


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), nullable=False, unique=True, index=True)
    phone = db.Column(db.String(30), nullable=True)
    password_hash = db.Column(db.String(255), nullable=False)
    email_notifications = db.Column(db.Boolean, nullable=False, default=True)
    security_alerts = db.Column(db.Boolean, nullable=False, default=True)
    scan_notifications = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    scans = db.relationship(
        "ScanHistory",
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="desc(ScanHistory.scanned_at)",
    )
    reset_tokens = db.relationship(
        "PasswordResetToken",
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    feedbacks = db.relationship(
        "Feedback",
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "full_name": self.full_name,
            "email": self.email,
            "phone": self.phone or "",
            "email_notifications": bool(self.email_notifications),
            "security_alerts": bool(self.security_alerts),
            "scan_notifications": bool(self.scan_notifications),
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class ScanHistory(db.Model):
    __tablename__ = "scan_history"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scan_type = db.Column(
        db.Enum("url", "message", "email", "file", name="scan_type_enum"),
        nullable=False,
    )
    input_content = db.Column(db.Text, nullable=False)
    prediction = db.Column(db.String(50), nullable=False)
    risk_level = db.Column(db.String(20), nullable=False)
    confidence_score = db.Column(db.Float, nullable=False)
    indicators_json = db.Column(db.Text, nullable=True)
    explanation = db.Column(db.Text, nullable=True)
    scanned_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    user = db.relationship("User", back_populates="scans")
    feedbacks = db.relationship(
        "Feedback",
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    def to_dict(self) -> dict:
        indicators = []
        if self.indicators_json:
            try:
                indicators = json.loads(self.indicators_json)
            except (ValueError, TypeError):
                indicators = []
        return {
            "id": self.id,
            "user_id": self.user_id,
            "scan_type": self.scan_type,
            "input_content": self.input_content,
            "prediction": self.prediction,
            "risk_level": self.risk_level,
            "confidence_score": round(float(self.confidence_score), 2),
            "indicators": indicators,
            "explanation": self.explanation or "",
            "scanned_at": self.scanned_at.isoformat() if self.scanned_at else None,
        }


class PasswordResetToken(db.Model):
    __tablename__ = "password_reset_tokens"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    token_hash = db.Column(db.String(64), nullable=False, unique=True)
    expires_at = db.Column(db.DateTime, nullable=False)
    used_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    user = db.relationship("User", back_populates="reset_tokens")


class Feedback(db.Model):
    __tablename__ = "feedback"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    scan_id = db.Column(
        db.Integer,
        db.ForeignKey("scan_history.id", ondelete="CASCADE"),
        nullable=False,
    )
    feedback_type = db.Column(db.String(40), nullable=False)
    comments = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    user = db.relationship("User", back_populates="feedbacks")
    scan = db.relationship("ScanHistory", back_populates="feedbacks")


class ContactMessage(db.Model):
    __tablename__ = "contact_messages"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), nullable=False)
    subject = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
