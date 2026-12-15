from tests.conftest import get_csrf, register_and_login


def test_csrf_enforced_on_mutations(client):
    res = client.post("/api/register", json={"email": "nocsrf@example.com"})
    assert res.status_code == 403


def test_profile_update_password_change_and_account_deletion(client):
    csrf, _ = register_and_login(client, email="profile@example.com")

    # Create a scan first to verify cascade deletion
    scan_res = client.post(
        "/api/detect/message",
        headers={"X-CSRF-Token": csrf},
        json={"message": "Hello, are we still meeting at 5pm today?"},
    )
    assert scan_res.status_code == 200

    # Update profile
    upd = client.put(
        "/api/profile",
        headers={"X-CSRF-Token": csrf},
        json={"full_name": "Alice Updated", "phone": "555-9999", "email_notifications": False},
    )
    assert upd.status_code == 200
    assert upd.get_json()["user"]["full_name"] == "Alice Updated"
    assert upd.get_json()["user"]["email_notifications"] is False

    # Change password
    pw_res = client.post(
        "/api/profile/change-password",
        headers={"X-CSRF-Token": csrf},
        json={
            "current_password": "Password123",
            "new_password": "UpdatedPass456",
            "confirm_password": "UpdatedPass456",
        },
    )
    assert pw_res.status_code == 200

    # Delete account requires DELETE + password
    bad_del = client.delete(
        "/api/profile",
        headers={"X-CSRF-Token": csrf},
        json={"confirmation": "NO", "password": "UpdatedPass456"},
    )
    assert bad_del.status_code == 400

    good_del = client.delete(
        "/api/profile",
        headers={"X-CSRF-Token": csrf},
        json={"confirmation": "DELETE", "password": "UpdatedPass456"},
    )
    assert good_del.status_code == 200

    # Session cleared & login fails
    assert client.get("/api/profile").status_code == 401
    new_csrf = get_csrf(client)
    login_after = client.post(
        "/api/login",
        headers={"X-CSRF-Token": new_csrf},
        json={"email": "profile@example.com", "password": "UpdatedPass456"},
    )
    assert login_after.status_code == 401
