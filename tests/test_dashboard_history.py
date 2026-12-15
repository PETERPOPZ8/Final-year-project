from tests.conftest import register_and_login


def test_dashboard_stats_history_search_filter_and_ownership(client):
    csrf_a, _ = register_and_login(client, email="usera@example.com")

    r1 = client.post(
        "/api/detect/url",
        headers={"X-CSRF-Token": csrf_a},
        json={"url": "https://www.wikipedia.org"},
    )
    assert r1.status_code == 200
    scan_a_id = r1.get_json()["scan"]["id"]

    r2 = client.post(
        "/api/detect/message",
        headers={"X-CSRF-Token": csrf_a},
        json={"message": "URGENT: Your bank account is blocked. Send OTP now to claim your lottery prize!"},
    )
    assert r2.status_code == 200

    dash = client.get("/api/dashboard")
    assert dash.status_code == 200
    stats = dash.get_json()["stats"]
    assert stats["total"] == 2

    hist_filtered = client.get("/api/history?type=url&q=wikipedia")
    assert hist_filtered.status_code == 200
    items = hist_filtered.get_json()["history"]
    assert len(items) == 1
    assert items[0]["id"] == scan_a_id

    # Logout User A, login as User B: cannot view or delete User A's scan
    client.post("/api/logout", headers={"X-CSRF-Token": csrf_a}, json={})
    csrf_b, _ = register_and_login(client, email="userb@example.com", name="Bob B")

    assert client.get(f"/api/history/{scan_a_id}").status_code == 404
    assert client.delete(f"/api/history/{scan_a_id}", headers={"X-CSRF-Token": csrf_b}).status_code == 404
    assert client.get("/api/dashboard").get_json()["stats"]["total"] == 0

    # User A logs back in and can delete own scan
    logout_b = client.post("/api/logout", headers={"X-CSRF-Token": csrf_b}, json={})
    csrf_fresh = logout_b.get_json()["csrf_token"]
    csrf_a2 = client.post(
        "/api/login",
        headers={"X-CSRF-Token": csrf_fresh},
        json={"email": "usera@example.com", "password": "Password123"},
    ).get_json()["csrf_token"]
    del_resp = client.delete(f"/api/history/{scan_a_id}", headers={"X-CSRF-Token": csrf_a2})
    assert del_resp.status_code == 200
    assert client.get("/api/dashboard").get_json()["stats"]["total"] == 1
