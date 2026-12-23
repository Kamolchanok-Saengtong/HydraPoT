"""
Fixtures for the fake-shell tests.

Every session here is reproducible: the clock is frozen, the register's seed
and Python's `random` are fixed, the config is the pinned copy in fixtures/, the
filesystem is Cowrie's committed stock tree, and routing ignores any Honey Router
trained on this machine.
"""
import os

import pytest
from freezegun import freeze_time

from tests.shell.harness import Session

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE_CONFIG = os.path.join(HERE, "fixtures", "config.yaml")
FROZEN_AT = "2026-06-01 12:00:00"
STOCK_TREE = os.path.join(os.path.dirname(os.path.dirname(HERE)), "plugins", "cowrie", "base", "fs.pickle")


@pytest.fixture(scope="session")
def config():
    from core.config_loader import load_config
    return load_config(FIXTURE_CONFIG)


@pytest.fixture(autouse=True)
def _pinned_router(config, monkeypatch):
    """core/router.py reads the real config.yaml once at import; point it at the fixture."""
    from core import router
    from prompt.fi_manager import FIScorer
    monkeypatch.setattr(router, "_AGENTS_ENABLED", {
        "cowrie": config.agents.cowrie.enabled,
        "on_device": config.agents.on_device.enabled,
        "cloud": config.agents.cloud.enabled,
    })
    monkeypatch.setattr(router, "_FI_ROUTING",
                        {int(k): v for k, v in dict(config.routing.fi_routing).items()})
    monkeypatch.setattr(router, "_FALLBACK", config.routing.fallback)
    monkeypatch.setattr(router, "_FI_FALLBACK", int(config.routing.fi_fallback))
    monkeypatch.setattr(router, "_MODE", "user_control")
    monkeypatch.setattr(router, "_scorer", FIScorer(fallback_fi=int(config.routing.fi_fallback)))


@pytest.fixture
def new_session(config, tmp_path, monkeypatch):
    """Factory: new_session(username="root", model=None) -> Session, with time frozen for the test."""
    from shell import session_setup
    from shell.state.profile import Profile
    # Cowrie's stock tree, committed and fixed. plugins/cowrie/fs.pickle is rebuilt by
    # every `hp --run` from this machine's config, so reading it made the transcripts
    # change after a run.
    monkeypatch.setattr(session_setup, "_load_profile", lambda config: Profile(STOCK_TREE, None))
    real_register = session_setup.Register
    monkeypatch.setattr(session_setup, "Register",
                        lambda seed=None, **kw: real_register(seed=b"\x01" * 16, **kw))
    freezer = freeze_time(FROZEN_AT, tick=False)
    freezer.start()
    made = []

    def make(username="root", model=None):
        s = Session(config, tmp_path / f"store{len(made)}", username=username, model=model)
        made.append(s)
        return s

    yield make
    freezer.stop()
