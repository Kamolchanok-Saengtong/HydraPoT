"""A Cowrie-only install: both model agents off, every command routed to Cowrie."""
import copy
import re

import pytest

from core import router
from tests.shell.harness import Session


@pytest.fixture
def cowrie_only(config, new_session, tmp_path, monkeypatch):
    # new_session is asked for its setup: the pinned filesystem, register seed and clock
    cfg = copy.deepcopy(config)
    cfg.agents.on_device.enabled = cfg.agents.cloud.enabled = False
    monkeypatch.setattr(router, "_AGENTS_ENABLED", {"cowrie": True, "on_device": False, "cloud": False})
    monkeypatch.setattr(router, "_FI_ROUTING", {i: "cowrie" for i in range(5)})
    return Session(cfg, tmp_path / "cowrie_only")


def test_systemctl_status_agrees_with_ps(cowrie_only):
    """Cowrie has no systemctl; a unit's status comes from the image's units and ps."""
    s = cowrie_only
    status = s.run("systemctl status ssh")
    assert "Active: active (running) since" in status
    pid = re.search(r"Main PID: (\d+) \(sshd\)", status).group(1)
    assert re.search(rf"^root\s+{pid}\s+1\s.*sshd", s.run("ps -ef"), re.M)
    assert s.run("systemctl status nosuch") == "Unit nosuch.service could not be found."
    assert not any("systemctl" in c[0] for c in s.cowrie.calls)
