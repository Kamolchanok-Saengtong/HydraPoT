"""A failed read of the command log must never be cached as "no activity"."""
import pandas as pd

from core import storage
from hydrasentinel import data


def test_a_failed_read_keeps_the_last_good_frame(monkeypatch):
    data.clear_caches()
    good = pd.DataFrame([{"id": 1, "session_id": "s", "timestamp": "2026-01-01 00:00:00",
                          "src_ip": "203.0.113.9", "cmd": "uname -a", "agent": "cowrie",
                          "fi_score": 1, "latency_ms": 5.0, "instance": "default"}])
    monkeypatch.setattr(storage, "query_all_df", lambda *a, **k: good.copy())
    assert len(data.load_all()) == 1

    def locked(*a, **k):
        raise RuntimeError("database is locked")
    monkeypatch.setattr(storage, "query_all_df", locked)
    data._cache["all_ts"] = 0                       # force a re-read
    assert len(data._read_all()) == 1               # the last good data, not empty
    assert data._cache["all_ts"] == 0               # and the failure was not cached as fresh
    data.clear_caches()
