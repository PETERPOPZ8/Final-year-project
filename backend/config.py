import os
from datetime import timedelta
from pathlib import Path
from urllib.parse import quote_plus
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = Path(__file__).resolve().parent

# Load .env from backend/.env first, then project root .env if present
load_dotenv(BACKEND_DIR / ".env")
load_dotenv(BASE_DIR / ".env")


class Config:
    """Application configuration loaded from environment variables."""

    SECRET_KEY = os.getenv("SECRET_KEY") or "dev-only-change-in-production-scamshield-key"
    APP_BASE_URL = os.getenv("APP_BASE_URL", "http://127.0.0.1:5000").rstrip("/")

    # Database configuration (MySQL default, optional DATABASE_URL override)
    DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
    DB_PORT = os.getenv("DB_PORT", "3306")
    DB_NAME = os.getenv("DB_NAME", "scam_detection_db")
    DB_USER = os.getenv("DB_USER", "root")
    DB_PASSWORD = os.getenv("DB_PASSWORD", "")

    _database_url = os.getenv("DATABASE_URL", "").strip()
    if _database_url:
        SQLALCHEMY_DATABASE_URI = _database_url
    else:
        _pwd = quote_plus(DB_PASSWORD)
        SQLALCHEMY_DATABASE_URI = (
            f"mysql+mysqlconnector://{DB_USER}:{_pwd}@{DB_HOST}:{DB_PORT}/{DB_NAME}"
        )

    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}

    # Session & Cookie Security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
    REMEMBER_ME_DAYS = int(os.getenv("REMEMBER_ME_DAYS", "14"))
    PERMANENT_SESSION_LIFETIME = timedelta(days=REMEMBER_ME_DAYS)

    # Request limits
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024  # 1 MB max JSON payload
    MAX_URL_LENGTH = 2048
    MAX_MESSAGE_LENGTH = 10000
    MAX_EMAIL_SUBJECT_LENGTH = 300
    MAX_EMAIL_BODY_LENGTH = 25000

    # SMTP settings for password reset
    SMTP_HOST = os.getenv("SMTP_HOST", "").strip()
    SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USER = os.getenv("SMTP_USER", "").strip()
    SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
    SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "true").lower() == "true"
    SMTP_FROM = os.getenv("SMTP_FROM", "no-reply@scamshield.local").strip()

    # ML Decision Thresholds (probabilities in [0, 1])
    SCAM_THRESHOLD = float(os.getenv("SCAM_THRESHOLD", "0.70"))
    SUSPICIOUS_THRESHOLD = float(os.getenv("SUSPICIOUS_THRESHOLD", "0.45"))
    LOW_CONFIDENCE_THRESHOLD = float(os.getenv("LOW_CONFIDENCE_THRESHOLD", "0.58"))

    # Rate Limiting
    RATELIMIT_STORAGE_URI = os.getenv("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True


class TestingConfig(Config):
    """Testing configuration using isolated in-memory or temp SQLite DB."""

    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = {}
    RATELIMIT_ENABLED = False
    SECRET_KEY = "test-secret-key"
