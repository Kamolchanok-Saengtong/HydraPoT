"""
A returning attacker finds what they left (shell/state/restore.py).

Runs only with the production store, so the database is replaced by stubs: one
earlier visit from the same address, with two commands typed.
"""
import pytest

PRIOR_CMDS = ["mkdir /tmp/keep", "whoami"]


@pytest.fixture
def earlier_visit(monkeypatch, tmp_path):
    from core import storage
    from shell.state import restore

    # restore() skips a visit older than the machine image; give it an image to date
    (tmp_path / "plugins" / "cowrie").mkdir(parents=True)
    (tmp_path / "plugins" / "cowrie" / "fs.pickle").write_bytes(b"")
    monkeypatch.setattr(restore, "_PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr(storage, "prior_sessions", lambda *a, **k: [
        {"session_id": "s1", "first": "2026-05-30 10:00:00", "last": "2026-05-30 10:07:00",
         "commands": len(PRIOR_CMDS)}])
    monkeypatch.setattr(storage, "commands_of", lambda *a, **k: list(PRIOR_CMDS))
    monkeypatch.setattr(storage, "state_rows_of", lambda *a, **k: [])
    monkeypatch.setattr(storage, "bump_counter", lambda *a, **k: None)


def test_returning_attacker_keeps_history_and_login(earlier_visit, config, tmp_path):
    from freezegun import freeze_time
    from tests.shell.conftest import FROZEN_AT
    from tests.shell.harness import Session

    with freeze_time(FROZEN_AT, tick=False):
        s = Session(config, tmp_path / "store", store="sqlite")
        history = s.run("history")
        bash_history = s.run("cat ~/.bash_history")
        last = s.run("last")

    assert "mkdir /tmp/keep" in history and "whoami" in history
    assert bash_history.splitlines()[:2] == PRIOR_CMDS
    assert "203.0.113.7" in last
