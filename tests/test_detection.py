from pathlib import Path

from backend.ml import predict as ml_predict
from tests.conftest import register_and_login


def test_url_message_email_detection_real_models(client):
    csrf, _ = register_and_login(client)

    # 1. URL Detection
    url_res = client.post(
        "/api/detect/url",
        headers={"X-CSRF-Token": csrf},
        json={"url": "http://192.168.1.50/paypal-verify-login-secure-update/auth"},
    )
    assert url_res.status_code == 200
    scan_url = url_res.get_json()["scan"]
    assert scan_url["scan_type"] == "url"
    assert scan_url["prediction"] in ("Safe/Legitimate", "Suspicious", "Scam/Phishing", "Uncertain")
    assert 0 <= scan_url["confidence_score"] <= 100
    assert isinstance(scan_url["indicators"], list) and len(scan_url["indicators"]) >= 1

    # 2. Message Detection (prize + OTP scam)
    msg_res = client.post(
        "/api/detect/message",
        headers={"X-CSRF-Token": csrf},
        json={
            "message": "CONGRATULATIONS! You won a $1000 lottery prize! Click http://bit.ly/claim-now and share your OTP immediately to pay the processing fee."
        },
    )
    assert msg_res.status_code == 200
    scan_msg = msg_res.get_json()["scan"]
    assert scan_msg["scan_type"] == "message"
    assert scan_msg["prediction"] in ("Suspicious", "Scam/Phishing")

    # 3. Email Detection
    email_res = client.post(
        "/api/detect/email",
        headers={"X-CSRF-Token": csrf},
        json={
            "sender": "support@secure-update-991.xyz",
            "subject": "URGENT: Your bank account has been suspended",
            "body": "Dear customer, click here immediately to verify your password, PIN and bank details or your account will be closed.",
        },
    )
    assert email_res.status_code == 200
    scan_email = email_res.get_json()["scan"]
    assert scan_email["scan_type"] == "email"
    assert any("SPF/DKIM/DMARC" in ind for ind in scan_email["indicators"])

    # 4. File Metadata Check
    file_res = client.post(
        "/api/detect/file",
        headers={"X-CSRF-Token": csrf},
        json={"filename": "invoice.pdf.exe", "file_size": 10240, "mime_type": "application/octet-stream"},
    )
    assert file_res.status_code == 200
    scan_file = file_res.get_json()["scan"]
    assert scan_file["scan_type"] == "file"
    assert scan_file["prediction"] == "Suspicious"


def test_detection_validation_and_missing_model_error(client, monkeypatch):
    csrf, _ = register_and_login(client)

    bad_url = client.post(
        "/api/detect/url",
        headers={"X-CSRF-Token": csrf},
        json={"url": "not a valid url with spaces"},
    )
    assert bad_url.status_code == 400

    empty_msg = client.post(
        "/api/detect/message",
        headers={"X-CSRF-Token": csrf},
        json={"message": "   "},
    )
    assert empty_msg.status_code == 400

    # Missing model file returns clear 503 error instead of faking predictions
    ml_predict.clear_model_cache()
    monkeypatch.setitem(ml_predict.MODEL_FILES, "url", Path("nonexistent_url_model.joblib"))
    missing = client.post(
        "/api/detect/url",
        headers={"X-CSRF-Token": csrf},
        json={"url": "https://example.com"},
    )
    assert missing.status_code == 503
    assert "missing" in missing.get_json()["error"].lower()
    ml_predict.clear_model_cache()
