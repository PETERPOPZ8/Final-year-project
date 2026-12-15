import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.app import create_app
from backend.config import TestingConfig
from backend.database import db as _db


@pytest.fixture()
def app():
    application = create_app(TestingConfig)
    with application.app_context():
        _db.drop_all()
        _db.create_all()
        yield application
        _db.session.remove()
        _db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


def get_csrf(client) -> str:
    resp = client.get("/api/csrf-token")
    assert resp.status_code == 200
    return resp.get_json()["csrf_token"]


def register_and_login(client, email="alice@example.com", password="Password123", name="Alice User"):
    csrf = get_csrf(client)
    reg = client.post(
        "/api/register",
        headers={"X-CSRF-Token": csrf},
        json={
            "full_name": name,
            "email": email,
            "phone": "555-0100",
            "password": password,
            "confirm_password": password,
            "terms": True,
        },
    )
    assert reg.status_code == 201

    login_resp = client.post(
        "/api/login",
        headers={"X-CSRF-Token": csrf},
        json={"email": email, "password": password, "remember_me": True},
    )
    assert login_resp.status_code == 200
    new_csrf = login_resp.get_json()["csrf_token"]
    return new_csrf, login_resp.get_json()["user"]
