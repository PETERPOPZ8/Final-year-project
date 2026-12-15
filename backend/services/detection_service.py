import json
import re
from flask import current_app
from sqlalchemy.exc import SQLAlchemyError

from backend.database import db
from backend.ml.predict import ModelNotReadyError, predict_text, predict_url
from backend.models import ScanHistory
from backend.services.validation import is_valid_email, validate_url_input


def _thresholds() -> tuple[float, float]:
    scam_th = float(current_app.config.get("SCAM_THRESHOLD", 0.70))
    low_conf_th = float(current_app.config.get("LOW_CONFIDENCE_THRESHOLD", 0.58))
    return scam_th, low_conf_th


def _save_scan(user_id: int, scan_type: str, input_content: str, result: dict) -> ScanHistory:
    record = ScanHistory(
        user_id=user_id,
        scan_type=scan_type,
        input_content=input_content,
        prediction=result["prediction"],
        risk_level=result["risk_level"],
        confidence_score=result["confidence_score"],
        indicators_json=json.dumps(result["indicators"]),
        explanation=result["explanation"],
    )
    db.session.add(record)
    db.session.commit()
    return record


def analyze_url(user_id: int, raw_url: str) -> tuple[dict, int]:
    max_len = int(current_app.config.get("MAX_URL_LENGTH", 2048))
    ok, clean_url, err = validate_url_input(raw_url, max_length=max_len)
    if not ok:
        return {"error": err}, 400

    scam_th, low_conf_th = _thresholds()
    try:
        result = predict_url(
            clean_url,
            scam_threshold=scam_th,
            low_confidence_threshold=low_conf_th,
        )
    except ModelNotReadyError as exc:
        return {"error": str(exc)}, 503

    try:
        record = _save_scan(user_id, "url", clean_url, result)
    except SQLAlchemyError:
        db.session.rollback()
        return {"error": "Prediction succeeded, but saving scan history failed."}, 500

    payload = record.to_dict()
    payload["scam_probability"] = result["scam_probability"]
    payload["disclaimer"] = result["disclaimer"]
    return {"scan": payload}, 200


RISKY_FILE_EXTENSIONS = {
    "exe", "bat", "cmd", "js", "jse", "vbs", "vbe", "scr", "msi",
    "ps1", "jar", "hta", "com", "pif", "reg", "wsf", "lnk", "iso",
}


def analyze_file_metadata(
    user_id: int,
    filename: str,
    file_size: int,
    mime_type: str = "",
) -> tuple[dict, int]:
    name = (filename or "").strip()
    if not name or len(name) > 255:
        return {"error": "Please select a valid file (name 1-255 characters)."}, 400
    try:
        size_bytes = int(file_size)
    except (TypeError, ValueError):
        return {"error": "Invalid file size."}, 400
    if size_bytes < 0:
        return {"error": "Invalid file size."}, 400

    mime = (mime_type or "unknown").strip()[:120]
    parts = [p.lower() for p in name.split(".") if p]
    ext = parts[-1] if len(parts) > 1 else ""
    has_double_ext = len(parts) >= 3 and ext in RISKY_FILE_EXTENSIONS

    indicators: list[str] = []
    if has_double_ext:
        indicators.append(f"Double extension detected (.{parts[-2]}.{ext}), a common masquerading trick.")
    if ext in RISKY_FILE_EXTENSIONS:
        indicators.append(f"File extension (.{ext}) can execute code or scripts.")
    if size_bytes > 25 * 1024 * 1024:
        indicators.append("File is larger than 25 MB.")

    if has_double_ext or ext in RISKY_FILE_EXTENSIONS:
        prediction = "Suspicious"
        risk_level = "Medium"
        confidence = 72.0 if has_double_ext else 65.0
    else:
        prediction = "Uncertain"
        risk_level = "Uncertain"
        confidence = 50.0
        indicators.append(
            "No risky executable extension flagged in metadata. "
            "Metadata inspection cannot detect embedded malware."
        )

    explanation = (
        "Metadata-only inspection of filename, extension, MIME type, and size. "
        "No binary file was uploaded or scanned for malware. "
        "Always scan attachments with dedicated endpoint antivirus software."
    )
    result = {
        "prediction": prediction,
        "risk_level": risk_level,
        "confidence_score": confidence,
        "indicators": indicators,
        "explanation": explanation,
    }
    display_item = f"{name} ({size_bytes} bytes, {mime})"

    try:
        record = _save_scan(user_id, "file", display_item, result)
    except SQLAlchemyError:
        db.session.rollback()
        return {"error": "Metadata check succeeded, but saving scan history failed."}, 500

    payload = record.to_dict()
    payload["disclaimer"] = explanation
    return {"scan": payload}, 200


def analyze_message(user_id: int, raw_text: str) -> tuple[dict, int]:
    text = (raw_text or "").strip()
    max_len = int(current_app.config.get("MAX_MESSAGE_LENGTH", 10000))
    if not text:
        return {"error": "Please enter a message to analyze."}, 400
    if len(text) > max_len:
        return {"error": f"Message exceeds maximum length of {max_len} characters."}, 400

    scam_th, low_conf_th = _thresholds()
    try:
        result = predict_text(
            text,
            scan_type="message",
            scam_threshold=scam_th,
            low_confidence_threshold=low_conf_th,
        )
    except ModelNotReadyError as exc:
        return {"error": str(exc)}, 503

    try:
        record = _save_scan(user_id, "message", text, result)
    except SQLAlchemyError:
        db.session.rollback()
        return {"error": "Prediction succeeded, but saving scan history failed."}, 500

    payload = record.to_dict()
    payload["scam_probability"] = result["scam_probability"]
    payload["disclaimer"] = result["disclaimer"]
    return {"scan": payload}, 200


RISKY_FILE_EXTENSIONS = {
    "exe", "bat", "cmd", "js", "jse", "vbs", "vbe", "scr", "msi",
    "ps1", "jar", "hta", "com", "pif", "reg", "wsf", "lnk", "iso",
}


def analyze_file_metadata(
    user_id: int,
    filename: str,
    file_size: int,
    mime_type: str = "",
) -> tuple[dict, int]:
    name = (filename or "").strip()
    if not name or len(name) > 255:
        return {"error": "Please select a valid file (name 1-255 characters)."}, 400
    try:
        size_bytes = int(file_size)
    except (TypeError, ValueError):
        return {"error": "Invalid file size."}, 400
    if size_bytes < 0:
        return {"error": "Invalid file size."}, 400

    mime = (mime_type or "unknown").strip()[:120]
    parts = [p.lower() for p in name.split(".") if p]
    ext = parts[-1] if len(parts) > 1 else ""
    has_double_ext = len(parts) >= 3 and ext in RISKY_FILE_EXTENSIONS

    indicators: list[str] = []
    if has_double_ext:
        indicators.append(f"Double extension detected (.{parts[-2]}.{ext}), a common masquerading trick.")
    if ext in RISKY_FILE_EXTENSIONS:
        indicators.append(f"File extension (.{ext}) can execute code or scripts.")
    if size_bytes > 25 * 1024 * 1024:
        indicators.append("File is larger than 25 MB.")

    if has_double_ext or ext in RISKY_FILE_EXTENSIONS:
        prediction = "Suspicious"
        risk_level = "Medium"
        confidence = 72.0 if has_double_ext else 65.0
    else:
        prediction = "Uncertain"
        risk_level = "Uncertain"
        confidence = 50.0
        indicators.append(
            "No risky executable extension flagged in metadata. "
            "Metadata inspection cannot detect embedded malware."
        )

    explanation = (
        "Metadata-only inspection of filename, extension, MIME type, and size. "
        "No binary file was uploaded or scanned for malware. "
        "Always scan attachments with dedicated endpoint antivirus software."
    )
    result = {
        "prediction": prediction,
        "risk_level": risk_level,
        "confidence_score": confidence,
        "indicators": indicators,
        "explanation": explanation,
    }
    display_item = f"{name} ({size_bytes} bytes, {mime})"

    try:
        record = _save_scan(user_id, "file", display_item, result)
    except SQLAlchemyError:
        db.session.rollback()
        return {"error": "Metadata check succeeded, but saving scan history failed."}, 500

    payload = record.to_dict()
    payload["disclaimer"] = explanation
    return {"scan": payload}, 200


def analyze_email(user_id: int, sender: str, subject: str, body: str) -> tuple[dict, int]:
    sender_clean = (sender or "").strip()
    subject_clean = (subject or "").strip()
    body_clean = (body or "").strip()

    max_subj = int(current_app.config.get("MAX_EMAIL_SUBJECT_LENGTH", 300))
    max_body = int(current_app.config.get("MAX_EMAIL_BODY_LENGTH", 25000))

    if not sender_clean or not is_valid_email(sender_clean):
        return {"error": "Please enter a valid sender email address."}, 400
    if len(subject_clean) > max_subj:
        return {"error": f"Email subject exceeds {max_subj} characters."}, 400
    if not body_clean:
        return {"error": "Please enter the email body content to analyze."}, 400
    if len(body_clean) > max_body:
        return {"error": f"Email body exceeds {max_body} characters."}, 400

    combined_for_ml = f"From: {sender_clean}\nSubject: {subject_clean}\n\n{body_clean}"
    scam_th, low_conf_th = _thresholds()
    try:
        result = predict_text(
            combined_for_ml,
            scan_type="email",
            scam_threshold=scam_th,
            low_confidence_threshold=low_conf_th,
        )
    except ModelNotReadyError as exc:
        return {"error": str(exc)}, 503

    # Add sender structural observations without ever claiming SPF/DKIM/DMARC verification
    sender_domain = sender_clean.split("@", 1)[-1].lower()
    if re.search(r"\d{3,}", sender_domain) or sender_domain.count("-") >= 2:
        result["indicators"].insert(
            0,
            f"Sender domain ({sender_domain}) contains unusual digits or multiple hyphens.",
        )

    display_item = f"From: {sender_clean} | Subject: {subject_clean or '(no subject)'}\n{body_clean[:500]}"
    try:
        record = _save_scan(user_id, "email", display_item, result)
    except SQLAlchemyError:
        db.session.rollback()
        return {"error": "Prediction succeeded, but saving scan history failed."}, 500

    payload = record.to_dict()
    payload["scam_probability"] = result["scam_probability"]
    payload["disclaimer"] = result["disclaimer"]
    return {"scan": payload}, 200


RISKY_FILE_EXTENSIONS = {
    "exe", "bat", "cmd", "js", "jse", "vbs", "vbe", "scr", "msi",
    "ps1", "jar", "hta", "com", "pif", "reg", "wsf", "lnk", "iso",
}


def analyze_file_metadata(
    user_id: int,
    filename: str,
    file_size: int,
    mime_type: str = "",
) -> tuple[dict, int]:
    name = (filename or "").strip()
    if not name or len(name) > 255:
        return {"error": "Please select a valid file (name 1-255 characters)."}, 400
    try:
        size_bytes = int(file_size)
    except (TypeError, ValueError):
        return {"error": "Invalid file size."}, 400
    if size_bytes < 0:
        return {"error": "Invalid file size."}, 400

    mime = (mime_type or "unknown").strip()[:120]
    parts = [p.lower() for p in name.split(".") if p]
    ext = parts[-1] if len(parts) > 1 else ""
    has_double_ext = len(parts) >= 3 and ext in RISKY_FILE_EXTENSIONS

    indicators: list[str] = []
    if has_double_ext:
        indicators.append(f"Double extension detected (.{parts[-2]}.{ext}), a common masquerading trick.")
    if ext in RISKY_FILE_EXTENSIONS:
        indicators.append(f"File extension (.{ext}) can execute code or scripts.")
    if size_bytes > 25 * 1024 * 1024:
        indicators.append("File is larger than 25 MB.")

    if has_double_ext or ext in RISKY_FILE_EXTENSIONS:
        prediction = "Suspicious"
        risk_level = "Medium"
        confidence = 72.0 if has_double_ext else 65.0
    else:
        prediction = "Uncertain"
        risk_level = "Uncertain"
        confidence = 50.0
        indicators.append(
            "No risky executable extension flagged in metadata. "
            "Metadata inspection cannot detect embedded malware."
        )

    explanation = (
        "Metadata-only inspection of filename, extension, MIME type, and size. "
        "No binary file was uploaded or scanned for malware. "
        "Always scan attachments with dedicated endpoint antivirus software."
    )
    result = {
        "prediction": prediction,
        "risk_level": risk_level,
        "confidence_score": confidence,
        "indicators": indicators,
        "explanation": explanation,
    }
    display_item = f"{name} ({size_bytes} bytes, {mime})"

    try:
        record = _save_scan(user_id, "file", display_item, result)
    except SQLAlchemyError:
        db.session.rollback()
        return {"error": "Metadata check succeeded, but saving scan history failed."}, 500

    payload = record.to_dict()
    payload["disclaimer"] = explanation
    return {"scan": payload}, 200
