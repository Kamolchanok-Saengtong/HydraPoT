"""
The pieces the Next.js dashboard (hydrasentinel/web) relies on: an operator session opens
/api/v1 without the API key, writes need the session's CSRF token, and
/ws/events pushes status, commands and alerts.

Operator accounts live in a throwaway database (HYDRAPOT_DASHBOARD_SESSION_DB);
capture data goes to the throwaway DB from tests/conftest.py.
"""
import pytest

KEY = "test-api-key"


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("HYDRAPOT_DASHBOARD_SESSION_DB", str(tmp_path / "users.db"))
    monkeypatch.setenv("HYDRAPOT_API_KEY", KEY)
    from fastapi.testclient import TestClient
    from hydrasentinel import auth as dash_auth
    from api import api_server

    dash_auth.write_credential("op", "correct horse battery staple")
    monkeypatch.setattr(api_server, "_health", lambda: [{"name": "Cowrie", "ok": True, "detail": "up"}])
    monkeypatch.setattr(api_server, "POLL_INTERVAL_S", 0.05)
    return TestClient(api_server.api, base_url="https://testserver")


def _sign_in(client):
    from hydrasentinel import auth as dash_auth
    cookie = dash_auth.open_session("op", "127.0.0.1")
    client.cookies.set(dash_auth.COOKIE, cookie)
    return cookie


def test_v1_needs_key_or_session(client):
    assert client.get("/api/v1/health").status_code == 401
    assert client.get("/api/v1/health", headers={"X-API-Key": KEY}).status_code == 200
    _sign_in(client)
    assert client.get("/api/v1/health").status_code == 200


def test_a_wrong_key_is_not_rescued_by_a_session(client):
    _sign_in(client)
    assert client.get("/api/v1/health", headers={"X-API-Key": "wrong"}).status_code == 401


def test_session_endpoint_returns_csrf(client):
    assert client.get("/_hp/session").status_code == 401
    cookie = _sign_in(client)
    from hydrasentinel import auth as dash_auth
    body = client.get("/_hp/session").json()
    assert body["username"] == "op"
    assert body["csrf"] == dash_auth.csrf_token(cookie)


def test_session_writes_need_csrf(client):
    cookie = _sign_in(client)
    from hydrasentinel import auth as dash_auth
    no_token = client.post("/api/v1/soar/report", json={})
    assert no_token.status_code == 403
    with_token = client.post("/api/v1/soar/report", json={},
                             headers={"X-HP-CSRF": dash_auth.csrf_token(cookie)})
    assert with_token.status_code != 403          # past the gate; the route decides the rest


def test_websocket_refuses_without_session(client):
    from starlette.websockets import WebSocketDisconnect
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/events") as ws:
            ws.receive_json()


def _fake_commands(monkeypatch, commands):
    from core import storage
    monkeypatch.setattr(storage, "max_command_id", lambda **k: commands[-1]["id"] if commands else 0)
    monkeypatch.setattr(storage, "query_after",
                        lambda after, limit=1000, **k: [c for c in commands if c["id"] > after][:limit])


def test_websocket_pushes_status_events_and_alerts(client, monkeypatch):
    from api import api_server
    from core import storage

    commands, alerts = [], []
    _fake_commands(monkeypatch, commands)
    monkeypatch.setattr(storage, "query_alerts", lambda **k: list(alerts))
    _sign_in(client)
    with client.websocket_connect("/ws/events") as ws:
        first = ws.receive_json()
        assert first == {"type": "status", "components": [{"name": "Cowrie", "ok": True, "detail": "up"}]}
        # the hub's first poll only takes a baseline; anything after it is new
        import time
        time.sleep(0.3)
        commands.append({"id": 1, "cmd": "uname -a", "src_ip": "203.0.113.9"})
        commands.append({"id": 2, "cmd": "id", "src_ip": "203.0.113.9"})
        alerts.append({"instance": "default", "alert_key": "a1", "title": "Miner",
                       "updated_at": "2026-06-01 12:00:00"})
        got = []
        while not {"events", "alert"} <= {m["type"] for m in got} and len(got) < 6:
            got.append(ws.receive_json())     # a status message may come first
        kinds = {m["type"] for m in got}
        assert {"events", "alert"} <= kinds
        batch = next(m for m in got if m["type"] == "events")
        assert [r["cmd"] for r in batch["rows"]] == ["uname -a", "id"]     # every command, in order
        alert = next(m for m in got if m["type"] == "alert")
        assert alert["alert_key"] == "a1"
    assert api_server._clients == set()


def test_a_flood_is_reported_never_silently_dropped(client, monkeypatch):
    from api import api_server
    monkeypatch.setattr(api_server, "EVENTS_PER_TICK", 5)
    commands = []
    _fake_commands(monkeypatch, commands)
    _sign_in(client)
    with client.websocket_connect("/ws/events") as ws:
        ws.receive_json()                           # status
        import time
        time.sleep(0.3)
        commands.extend({"id": i, "cmd": f"c{i}"} for i in range(1, 13))
        got = []
        while len(got) < 2:
            m = ws.receive_json()
            if m["type"] != "status":
                got.append(m)
        skipped, batch = got
    assert skipped == {"type": "skipped", "n": 7}
    assert [r["cmd"] for r in batch["rows"]] == ["c8", "c9", "c10", "c11", "c12"]   # the newest, in order


def test_alert_state_change_records_operator(client):
    from core import storage
    from hydrasentinel import auth as dash_auth
    storage.upsert_alert({"alert_key": "k1", "instance": "default", "title": "Miner",
                          "severity": "high", "first_seen": "2026-06-01 12:00:00",
                          "last_seen": "2026-06-01 12:05:00"})
    cookie = _sign_in(client)
    csrf = {"X-HP-CSRF": dash_auth.csrf_token(cookie)}

    assert client.post("/api/v1/alerts/state", json={"alert_key": "k1", "state": "acknowledged"}).status_code == 403
    r = client.post("/api/v1/alerts/state", json={"alert_key": "k1", "state": "acknowledged"}, headers=csrf)
    assert r.status_code == 200 and r.json()["by"] == "op"
    row = storage.get_alert("k1")
    assert row["state"] == "acknowledged" and row["acknowledged_by"] == "op"

    assert client.post("/api/v1/alerts/state", json={"alert_key": "k1", "state": "bogus"}, headers=csrf).status_code == 422
    assert client.post("/api/v1/alerts/state", json={"alert_key": "nope", "state": "closed"}, headers=csrf).status_code == 404


def test_soar_status_shape(client):
    _sign_in(client)
    r = client.get("/api/v1/soar/status")
    assert r.status_code == 200
    body = r.json()
    assert {"n_active", "hook_on", "hook_sent", "teams_sent", "feed_total", "canary_on"} <= body.keys()
    assert not any("http" in str(v) for v in body.values())   # no webhook URL leaks to the browser


def test_summary_view_is_json_with_open_alerts(client):
    from core import storage
    from hydrasentinel import data
    data.clear_caches()                 # another test may have cached an empty frame
    storage.insert_command({"timestamp": "2026-06-01 12:00:00", "session_id": "s1", "src_ip": "45.33.32.156",
                            "cmd": "uname -a", "response": "", "agent": "cowrie", "fi_score": 0, "latency_ms": 3})
    storage.upsert_alert({"alert_key": "k2", "instance": "default", "title": "Recon", "severity": "medium",
                          "first_seen": "2026-06-01 12:00:00", "last_seen": "2026-06-01 12:00:00"})
    _sign_in(client)
    for since in ("all", "24h", "nonsense"):        # an unknown window falls back to all
        r = client.get("/api/v1/views/summary", params={"since": since})
        assert r.status_code == 200
    body = client.get("/api/v1/views/summary").json()
    assert body["any_data"] is True and body["commands"] == 1
    assert [a["alert_key"] for a in body["alerts"]["open"]] == ["k2"]
    assert {"overview", "map", "savings", "intel", "agents", "auth"} <= body.keys()
    # A window with nothing in it says so instead of leaving the page half-built.
    from api.services.summary_view import summary_view
    empty = summary_view("no-such-sensor", "ALL")
    assert empty["empty_window"] is True and "commands" not in empty


def test_assistant_view_never_carries_the_key(client, monkeypatch):
    monkeypatch.setenv("AI_API_KEY", "sk-should-not-leak")
    _sign_in(client)
    r = client.get("/api/v1/views/assistant")
    assert r.status_code == 200
    body = r.json()
    assert {"available", "greeting", "unavailable", "suggestions"} <= body.keys()
    assert "sk-should-not-leak" not in r.text


def test_accounts_need_a_person_and_an_admin(client):
    from hydrasentinel import auth as dash_auth
    # API key: a machine, so no account management.
    assert client.get("/api/v1/accounts", headers={"X-API-Key": KEY}).status_code == 403
    dash_auth.set_role("op", dash_auth.ADMIN)
    cookie = _sign_in(client)
    csrf = {"X-HP-CSRF": dash_auth.csrf_token(cookie)}
    body = client.get("/api/v1/accounts").json()
    assert body["me"] == "op" and body["admin"] is True
    assert [u["username"] for u in body["users"]] == ["op"] and "password" not in str(body)

    r = client.post("/api/v1/accounts/invite", json={"username": "night-shift"}, headers=csrf)
    assert r.status_code == 200 and dash_auth.INVITE_PATH in r.json()["link"]
    inv = client.get("/api/v1/accounts").json()["invites"]
    assert inv and inv[0]["for"] == "night-shift" and inv[0]["link"]
    assert client.post("/api/v1/accounts/invite", json={"username": "op"}, headers=csrf).status_code == 422
    assert client.post("/api/v1/accounts/invite/revoke", json={"id": inv[0]["id"]}, headers=csrf).status_code == 200
    assert client.post("/api/v1/accounts/delete", json={"username": "op"}, headers=csrf).status_code == 422   # not yourself

    # A non-admin can look but not change anything, and never sees a link.
    dash_auth.write_credential("viewer", "another long passphrase")
    client.cookies.set(dash_auth.COOKIE, dash_auth.open_session("viewer", "127.0.0.1"))
    viewer_csrf = {"X-HP-CSRF": dash_auth.csrf_token(client.cookies.get(dash_auth.COOKIE))}
    assert client.get("/api/v1/accounts").json()["admin"] is False
    assert client.post("/api/v1/accounts/invite", json={}, headers=viewer_csrf).status_code == 403
