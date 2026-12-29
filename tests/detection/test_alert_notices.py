"""Push messages go out once per alert group, not once per alert: one attacker
raising 500 alerts must not page someone 500 times. The file feed still gets
every alert."""
import time

import pytest

from core import storage
from threat_intel import alert_records as ar


@pytest.fixture
def sent(monkeypatch, tmp_path):
    storage.init_db()
    rules = tmp_path / "rules.yml"
    rules.write_text("rules:\n  - id: r\n    title: Loader dropped\n"
                     "    description: a test rule\n    when: {min_severity: low}\n    notify: [file, channels]\n")
    monkeypatch.setattr(ar, "RULES_PATH", str(rules))
    out = {"channels": [], "file": []}
    monkeypatch.setitem(ar.SENDERS, "channels", lambda a: out["channels"].append(a) or True)
    monkeypatch.setitem(ar.SENDERS, "file", lambda a: out["file"].append(a) or True)
    return out


def _raise(*keys, ip="203.0.113.5", severity="high"):
    for k in keys:
        storage.upsert_alert({"instance": "default", "alert_key": k, "alert_rule": "r",
                              "title": "Loader dropped", "severity": severity,
                              "src_ip": ip, "last_seen": "2026-12-29 10:00:00"})


def _route(at):
    return ar.route_alerts(path=ar.RULES_PATH, now=at)


def test_a_new_group_sends_one_message_and_files_every_alert(sent):
    _raise("a1", "a2", "a3")
    _route(time.time())
    assert len(sent["file"]) == 3
    assert len(sent["channels"]) == 1
    msg = sent["channels"][0]
    assert msg["group_kind"] == "new" and msg["group_count"] == 3


def test_more_alerts_fold_into_one_hourly_update(sent):
    now = time.time()
    _raise("a1")
    _route(now)
    _raise("a2", "a3")
    r = _route(now + 60)                    # inside the hour: folded, not sent
    assert sorted(r["folded"]) == ["a2", "a3"]
    assert len(sent["channels"]) == 1 and len(sent["file"]) == 3
    assert not storage.query_alerts(unrouted_only=True)   # still delivered

    # the group goes quiet; the update still comes once the hour is up
    _route(now + ar.UPDATE_EVERY + 5)
    assert len(sent["channels"]) == 2
    update = sent["channels"][1]
    assert update["group_kind"] == "update" and update["group_count"] == 2

    _route(now + 2 * ar.UPDATE_EVERY + 10)  # nothing new: nothing sent
    assert len(sent["channels"]) == 2


def test_an_update_counts_folded_and_new_alerts_together(sent):
    now = time.time()
    _raise("a1")
    _route(now)
    _raise("a2")
    _route(now + 60)
    _raise("a3", "a4")
    _route(now + ar.UPDATE_EVERY + 5)
    assert [m["group_count"] for m in sent["channels"]] == [1, 3]


def test_each_source_is_its_own_group(sent):
    _raise("a1", ip="203.0.113.5")
    _raise("b1", ip="198.51.100.7")
    _route(time.time())
    assert sorted(m["src_ip"] for m in sent["channels"]) == ["198.51.100.7", "203.0.113.5"]


def test_the_message_leads_with_the_worst_alert(sent):
    _raise("a1", severity="low")
    _raise("a2", severity="critical")
    _route(time.time())
    assert sent["channels"][0]["alert_key"] == "a2"


def test_a_failed_send_is_retried(sent, monkeypatch):
    monkeypatch.setitem(ar.SENDERS, "channels", lambda a: False)
    _raise("a1", "a2")
    _route(time.time())
    assert len(storage.query_alerts(unrouted_only=True)) == 2
    monkeypatch.setitem(ar.SENDERS, "channels", lambda a: sent["channels"].append(a) or True)
    _route(time.time())
    assert len(sent["channels"]) == 1 and sent["channels"][0]["group_count"] == 2


def test_the_text_says_new_or_still_active():
    from threat_intel.alert_channels import AlertManager
    fmt = AlertManager.__new__(AlertManager)._format_finding
    base = {"severity": "high", "title": "Loader dropped", "alert_rule": "r", "src_ip": "203.0.113.5"}
    new = fmt(dict(base, group_kind="new", group_count=3))
    assert "3 alerts from 203.0.113.5" in new["body"]
    upd = fmt(dict(base, group_kind="update", group_count=7, group_since="2026-12-29 10:00:00"))
    assert "still active" in upd["title"] and "(7 more)" in upd["title"]
    assert "7 more alerts from 203.0.113.5 since 2026-12-29 10:00:00" in upd["body"]


def test_alerts_sent_before_grouping_are_not_counted_again(tmp_path):
    """An existing database gets the column with its routed alerts marked as
    announced: they each had their own message already."""
    import sqlite3
    from core.storage import schema
    old = str(tmp_path / "old.db")
    line = "    notified_at      TEXT       -- this alert carried its group's push message\n"
    assert line in schema.SCHEMA
    old_schema = schema.SCHEMA.replace(line, "").replace(
        "NULL when several\n", "NULL when several\n", 1).replace(
        "src_ip           TEXT,      -- the one source behind it; NULL when several\n);",
        "src_ip           TEXT       -- the one source behind it; NULL when several\n);")
    with sqlite3.connect(old) as c:
        c.executescript(old_schema)
        c.execute("INSERT INTO alerts (alert_key, alert_rule, src_ip, routed_at) "
                  "VALUES ('old', 'r', '203.0.113.5', '2026-12-01 10:00:00')")
    storage.init_db(old)
    with sqlite3.connect(old) as c:
        assert c.execute("SELECT notified_at FROM alerts").fetchone()[0] == "2026-12-01 10:00:00"
    assert storage.group_notice({"alert_key": "x", "alert_rule": "r", "src_ip": "203.0.113.5"},
                                path=old) == ("2026-12-01 10:00:00", 0)
