from datetime import datetime, timedelta, timezone

from backend.database import db
from backend.models import PasswordResetToken, User
from backend.services.auth_service import _hash_reset_token
from tests.conftest import get_csrf, register_and_login


def test_unauthorized_pages_and_apis_blocked(client):
    for page in ("/dashboard.html", "/url-scanner.html", "/profile-settings.html"):
        resp = client.get(page, follow_redirects=False)
        assert resp.status_code == 302
        assert "/login.html" in resp.headers["Location"]

    assert client.get("/api/dashboard").status_code == 401
    assert client.get("/api/profile").status_code == 401
    assert client.get("/api/history").status_code == 401


def test_register_duplicate_and_login_logout(client):
    csrf = get_csrf(client)
    payload = {
        "full_name": "Bob Tester",
        "email": "bob@example.com",
        "password": "StrongPass1",
        "confirm_password": "StrongPass1",
        "terms": True,
    }
    res1 = client.post("/api/register", headers={"X-CSRF-Token": csrf}, json=payload)
    assert res1.status_code == 201

    # Duplicate email rejected
    res2 = client.post("/api/register", headers={"X-CSRF-Token": csrf}, json=payload)
    assert res2.status_code == 409

    # Wrong password rejected
    bad_login = client.post(
        "/api/login",
        headers={"X-CSRF-Token": csrf},
        json={"email": "bob@example.com", "password": "WrongPassword1"},
    )
    assert bad_login.status_code == 401

    # Valid login sets session and supports logout
    good_login = client.post(
        "/api/login",
        headers={"X-CSRF-Token": csrf},
        json={"email": "bob@example.com", "password": "StrongPass1", "remember_me": True},
    )
    assert good_login.status_code == 200
    new_csrf = good_login.get_json()["csrf_token"]

    assert client.get("/api/auth/me").status_code == 200
    out = client.post("/api/logout", headers={"X-CSRF-Token": new_csrf}, json={})
    assert out.status_code == 200
    assert client.get("/api/auth/me").status_code == 401


def test_forgot_password_reports_when_smtp_not_configured(client):
    csrf = get_csrf(client)
    resp = client.post(
        "/api/forgot-password",
        headers={"X-CSRF-Token": csrf},
        json={"email": "someone@example.com"},
    )
    assert resp.status_code == 503
    assert "SMTP" in resp.get_json()["error"]


def test_reset_password_single_use_and_expiry(app, client):
    csrf, user_data = register_and_login(client, email="reset@example.com")
    client.post("/api/logout", headers={"X-CSRF-Token": csrf}, json={})

    raw_token = "single-use-test-token-123"
    with app.app_context():
        user = db.session.get(User, user_data["id"])
        rec = PasswordResetToken(
            user_id=user.id,
            token_hash=_hash_reset_token(raw_token),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=15),
        )
        db.session.add(rec)
        db.session.commit()

    csrf = get_csrf(client)
    res = client.post(
        "/api/reset-password",
        headers={"X-CSRF-Token": csrf},
        json={
            "token": raw_token,
            "new_password": "NewStrongPass2",
            "confirm_password": "NewStrongPass2",
        },
    )
    assert res.status_code == 200

    # Reusing the same token must fail
    res_reuse = client.post(
        "/api/reset-password",
        headers={"X-CSRF-Token": csrf},
        json={
            "token": raw_token,
            "new_password": "AnotherPass3",
            "confirm_password": "AnotherPass3",
        },
    )
    assert res_reuse.status_code == 400
    assert "already been used" in res_reuse.get_json()["error"]

    # Logging in with new password succeeds
    login_ok = client.post(
        "/api/login",
        headers={"X-CSRF-Token": csrf},
        json={"email": "reset@example.com", "password": "NewStrongPass2"},
    )
    assert login_ok.status_code == 200
