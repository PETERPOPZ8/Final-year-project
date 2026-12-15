from collections import defaultdict
from datetime import datetime, timedelta, timezone

from flask import Blueprint, jsonify, request, session
from sqlalchemy import func, or_
from sqlalchemy.exc import SQLAlchemyError

from backend.database import db
from backend.models import ScanHistory, User
from backend.services.auth_service import validate_csrf_token

dashboard_bp = Blueprint("dashboard", __name__)


def _require_auth():
    user_id = session.get("user_id")
    if not user_id:
        return None
    return db.session.get(User, user_id)


@dashboard_bp.route("/api/dashboard", methods=["GET"])
def get_dashboard():
    user = _require_auth()
    if not user:
        return jsonify({"error": "Authentication required."}), 401

    try:
        rows = (
            ScanHistory.query.filter_by(user_id=user.id)
            .order_by(ScanHistory.scanned_at.desc())
            .all()
        )
    except SQLAlchemyError:
        return jsonify({"error": "Database error loading dashboard data."}), 500

    total = len(rows)
    safe = sum(1 for r in rows if r.prediction == "Safe/Legitimate")
    suspicious = sum(1 for r in rows if r.prediction in ("Suspicious", "Uncertain"))
    scam = sum(1 for r in rows if r.prediction == "Scam/Phishing")

    by_type = {"url": 0, "message": 0, "email": 0, "file": 0}
    for r in rows:
        if r.scan_type in by_type:
            by_type[r.scan_type] += 1

    # Last 7 days daily breakdown for trend chart
    today = datetime.now(timezone.utc).date()
    days = [(today - timedelta(days=i)) for i in range(6, -1, -1)]
    day_counts = {d.isoformat(): {"safe": 0, "suspicious": 0, "scam": 0} for d in days}
    for r in rows:
        if r.scanned_at:
            d_key = r.scanned_at.date().isoformat()
            if d_key in day_counts:
                if r.prediction == "Safe/Legitimate":
                    day_counts[d_key]["safe"] += 1
                elif r.prediction == "Scam/Phishing":
                    day_counts[d_key]["scam"] += 1
                else:
                    day_counts[d_key]["suspicious"] += 1

    return jsonify({
        "user": user.to_dict(),
        "stats": {
            "total": total,
            "safe": safe,
            "suspicious": suspicious,
            "scam": scam,
        },
        "charts": {
            "by_prediction": {
                "labels": ["Safe", "Suspicious/Uncertain", "Scam/Phishing"],
                "values": [safe, suspicious, scam],
            },
            "by_type": {
                "labels": ["URL", "Message", "Email", "File"],
                "values": [by_type["url"], by_type["message"], by_type["email"], by_type["file"]],
            },
            "daily_trend": {
                "labels": list(day_counts.keys()),
                "safe": [day_counts[k]["safe"] for k in day_counts],
                "suspicious": [day_counts[k]["suspicious"] for k in day_counts],
                "scam": [day_counts[k]["scam"] for k in day_counts],
            },
        },
        "recent_scans": [r.to_dict() for r in rows[:8]],
    }), 200


@dashboard_bp.route("/api/history", methods=["GET"])
def get_history():
    user = _require_auth()
    if not user:
        return jsonify({"error": "Authentication required."}), 401

    q = (request.args.get("q") or "").strip()
    scan_type = (request.args.get("type") or "").strip().lower()
    prediction = (request.args.get("prediction") or "").strip()
    try:
        limit = min(max(int(request.args.get("limit", 50)), 1), 200)
    except ValueError:
        limit = 50

    query = ScanHistory.query.filter_by(user_id=user.id)
    if scan_type in ("url", "message", "email", "file"):
        query = query.filter(ScanHistory.scan_type == scan_type)
    if prediction:
        query = query.filter(ScanHistory.prediction == prediction)
    if q:
        like_pat = f"%{q}%"
        query = query.filter(
            or_(
                ScanHistory.input_content.ilike(like_pat),
                ScanHistory.prediction.ilike(like_pat),
                ScanHistory.explanation.ilike(like_pat),
            )
        )

    try:
        items = query.order_by(ScanHistory.scanned_at.desc()).limit(limit).all()
    except SQLAlchemyError:
        return jsonify({"error": "Database error fetching scan history."}), 500

    return jsonify({"history": [item.to_dict() for item in items]}), 200


@dashboard_bp.route("/api/history/<int:scan_id>", methods=["GET"])
def get_history_item(scan_id: int):
    user = _require_auth()
    if not user:
        return jsonify({"error": "Authentication required."}), 401

    record = ScanHistory.query.filter_by(id=scan_id, user_id=user.id).first()
    if not record:
        return jsonify({"error": "Scan record not found."}), 404
    return jsonify({"scan": record.to_dict()}), 200


@dashboard_bp.route("/api/history/<int:scan_id>", methods=["DELETE"])
def delete_history_item(scan_id: int):
    user = _require_auth()
    if not user:
        return jsonify({"error": "Authentication required."}), 401

    csrf_token = request.headers.get("X-CSRF-Token")
    if not validate_csrf_token(csrf_token):
        return jsonify({"error": "Invalid or missing CSRF token."}), 403

    record = ScanHistory.query.filter_by(id=scan_id, user_id=user.id).first()
    if not record:
        return jsonify({"error": "Scan record not found."}), 404

    try:
        db.session.delete(record)
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify({"error": "Failed to delete scan record."}), 500

    return jsonify({"message": "Scan record deleted.", "deleted_id": scan_id}), 200
