"""Alerts folded per attacker and rule (/alerts/groups), and triaged per group."""
import sqlite3

from tests.api.test_live import KEY, _sign_in, client  # noqa: F401  (fixture)

BOT, OTHER = "45.33.32.20", "45.33.32.21"


def _raise(n, src, rule="critical-behaviour", severity="critical", start=0):
    from core import storage
    for i in range(start, start + n):
        storage.upsert_alert({
            "alert_key": f"{rule}|same_sequence|{src}-{i}", "instance": "default",
            "alert_rule": rule, "title": "Critical behaviour observed", "severity": severity,
            "link_type": "same_sequence", "link_value": f"{src}-{i}", "member_count": 1,
            "distinct_sources": 1, "src_ip": src,
            "first_seen": f"2026-06-01 12:{i // 60 % 60:02d}:{i % 60:02d}",
            "last_seen": f"2026-06-01 12:{i // 60 % 60:02d}:{i % 60:02d}"})


def test_one_bot_is_one_row(client):
    from core import storage
    _raise(300, BOT)
    _raise(2, OTHER, severity="high")
    storage.upsert_alert({"alert_key": "shared", "instance": "default", "alert_rule": "critical-behaviour",
                          "title": "Shared tooling", "severity": "high", "src_ip": None,
                          "distinct_sources": 4, "last_seen": "2026-06-01 11:00:00"})
    groups = client.get("/api/v1/alerts/groups", headers={"X-API-Key": KEY}).json()
    by_src = {g["src_ip"]: g for g in groups["items"]}
    assert groups["total"] == 3
    bot = by_src[BOT]
    assert bot["alert_count"] == 300 and bot["states"] == {"new": 300, "acknowledged": 0, "closed": 0}
    assert bot["first_seen"] == "2026-06-01 12:00:00" and bot["last_seen"] == "2026-06-01 12:04:59"
    assert bot["alert_id"] is None                   # a group, not one alert
    # several sources stays its own row, openable as that alert
    assert by_src[None]["alert_count"] == 1 and by_src[None]["alert_id"] == "shared"

    members = client.get("/api/v1/alerts", params={"alert_rule": "critical-behaviour", "src_ip": BOT,
                                                   "limit": 500}, headers={"X-API-Key": KEY}).json()
    assert members["total"] == 300


def test_group_state_moves_every_member(client):
    from core import storage
    from hydrasentinel import auth as dash_auth
    _raise(5, BOT)
    _raise(1, OTHER)
    storage.set_alert_state(f"critical-behaviour|same_sequence|{BOT}-0", "closed")
    csrf = {"X-HP-CSRF": dash_auth.csrf_token(_sign_in(client))}
    body = {"alert_rule": "critical-behaviour", "src_ip": BOT, "state": "acknowledged"}

    assert client.post("/api/v1/alerts/groups/state", json=body).status_code == 403
    r = client.post("/api/v1/alerts/groups/state", json=body, headers=csrf)
    assert r.status_code == 200 and r.json()["changed"] == 4 and r.json()["by"] == "op"
    states = {a["alert_key"].rsplit("-", 1)[1]: a["state"]
              for a in storage.query_alerts(alert_rule="critical-behaviour", src_ip=BOT)}
    assert states == {"0": "closed", "1": "acknowledged", "2": "acknowledged",
                      "3": "acknowledged", "4": "acknowledged"}     # closed stays closed
    assert storage.query_alerts(src_ip=OTHER)[0]["state"] == "new"   # another source untouched

    open_tab = client.get("/api/v1/alerts/groups", params={"state": "new"}).json()
    assert [g["src_ip"] for g in open_tab["items"]] == [OTHER]

    assert client.post("/api/v1/alerts/groups/state", json={**body, "src_ip": ""}, headers=csrf).status_code == 422
    assert client.post("/api/v1/alerts/groups/state", json={**body, "src_ip": "10.9.9.9"},
                       headers=csrf).status_code == 404


def test_raised_alerts_record_their_one_source():
    from threat_intel.alert_records import _single_source
    assert _single_source({"link_type": "same_sequence", "src_ips": [BOT]}) == BOT
    assert _single_source({"link_type": "same_sequence", "src_ips": [BOT, OTHER]}) is None
    assert _single_source({"link_type": "same_source_address", "link_value": BOT, "src_ips": []}) == BOT


def test_an_old_database_gets_the_column(tmp_path):
    from core.storage import connection
    old = tmp_path / "old.db"
    with sqlite3.connect(old) as c:      # the alerts table as it shipped before src_ip
        c.execute("CREATE TABLE alerts (id INTEGER PRIMARY KEY, instance TEXT NOT NULL DEFAULT 'default', "
                  "alert_key TEXT NOT NULL, alert_rule TEXT, detection_rule TEXT, link_type TEXT, "
                  "link_value TEXT, title TEXT, severity TEXT, member_count INTEGER, distinct_sources INTEGER, "
                  "first_seen TEXT, last_seen TEXT, created_at TEXT, updated_at TEXT, "
                  "state TEXT NOT NULL DEFAULT 'new', acknowledged_by TEXT, acknowledged_at TEXT, "
                  "closed_at TEXT, note TEXT, routed_at TEXT)")
        c.execute("INSERT INTO alerts (alert_key, title) VALUES ('kept', 'from before')")
    with connection.connect(str(old)) as conn:
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(alerts)")}
        assert "src_ip" in cols
        assert conn.execute("SELECT title FROM alerts").fetchone()["title"] == "from before"
