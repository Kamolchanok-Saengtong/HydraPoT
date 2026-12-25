"""One source address cannot hold every connection slot."""
import pytest

from core import ssh_server as srv


class Conn:
    def __init__(self, ip, port):
        self.peer, self.aborted = (ip, port), False

    def get_extra_info(self, key):
        return self.peer if key == "peername" else None

    def abort(self):
        self.aborted = True


@pytest.fixture
def limits(monkeypatch):
    events = []
    monkeypatch.setattr(srv.storage, "insert_auth", events.append)
    monkeypatch.setattr(srv, "MAX_SESSIONS", 5)
    monkeypatch.setattr(srv, "MAX_PER_SOURCE", 2)
    monkeypatch.setattr(srv, "_active_sessions", 0)
    monkeypatch.setattr(srv, "_per_source", {})
    return events


def _open(ip, port):
    s, c = srv.HoneypotServer(), Conn(ip, port)
    s.connection_made(c)
    return s, c


def test_a_bot_gets_its_share_and_others_still_get_in(limits):
    bot = [_open("45.33.32.20", p) for p in range(4)]
    assert [c.aborted for _, c in bot] == [False, False, True, True]
    other = [_open(f"45.33.32.{i}", 1) for i in (21, 22, 23)]
    assert not any(c.aborted for _, c in other)          # 2 + 3 = the global 5
    assert _open("45.33.32.24", 1)[1].aborted            # global cap still holds
    refused = [e for e in limits if e["event"] == "refused_per_source"]
    assert [e["src_ip"] for e in refused] == ["45.33.32.20", "45.33.32.20"]


def test_a_slot_comes_back_when_the_connection_ends(limits):
    a, _ = _open("45.33.32.20", 1)
    _open("45.33.32.20", 2)
    assert _open("45.33.32.20", 3)[1].aborted
    a.connection_lost(None)
    a.connection_lost(None)                              # released once, not twice
    assert not _open("45.33.32.20", 4)[1].aborted
    assert _open("45.33.32.20", 5)[1].aborted
    assert srv._per_source == {"45.33.32.20": 2}


def test_refused_at_capacity_gives_back_its_address_slot(limits, monkeypatch):
    monkeypatch.setattr(srv, "MAX_SESSIONS", 1)
    _open("45.33.32.20", 1)
    s, c = _open("45.33.32.21", 1)
    assert c.aborted and "45.33.32.21" not in srv._per_source
