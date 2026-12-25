"""Attackers cannot run up the operator's cloud bill: past a limit the local
model, or else Cowrie, answers instead, and the attacker still gets an answer."""
import copy

import pytest

from core import router, storage
from shell.agents.budget import COUNTER
from tests.shell.harness import StubAgent, Terminal

CMD = "python3 -c 'import os; print(os.getpid())'"     # a real command a model answers


def _session(config, tmp_path, *, daily=0, per_session=0, local=True, instance="budget"):
    from shell import session as _session
    cfg = copy.deepcopy(config)
    cfg.agents.cloud.enabled = True
    cfg.agents.on_device.enabled = local
    cfg.agents.cloud.daily_call_limit = daily
    cfg.agents.cloud.session_call_limit = per_session
    cfg.honeypot.instance_name = instance
    cfg.guardrail.validate = False
    cloud, local_model, cowrie = StubAgent("cloud"), StubAgent("model"), StubAgent("cowrie")
    term = Terminal()
    handle = _session.make_command_handler(
        cowrie, cfg, ondevice=local_model if local else None, cloud=cloud,
        src_ip="203.0.113.7", public_ip="203.0.113.7", plugins=None,
        username="root", store="json", store_dir=str(tmp_path / instance))

    def run(cmd):
        out, err = handle(cmd, term.write, term.read)
        return term.take() + (out or "") + (err or "")
    return run, cloud, local_model, cowrie


@pytest.fixture(autouse=True)
def to_cloud(monkeypatch, new_session):
    monkeypatch.setattr(router, "_AGENTS_ENABLED", {"cowrie": True, "on_device": True, "cloud": True})
    monkeypatch.setattr(router, "_FI_ROUTING", {i: "cloud" for i in range(5)})


def test_a_session_past_its_limit_gets_the_local_model(config, tmp_path):
    # one cloud command is up to GATE_CANDIDATES calls, so 4 calls is two commands
    run, cloud, local, _ = _session(config, tmp_path, per_session=4, instance="per-session")
    run(CMD)
    run(CMD)
    assert len(cloud.calls) == 4 and local.calls == []
    assert run(CMD) == "<<model>>"            # the attacker still gets an answer
    assert len(cloud.calls) == 4               # and the cloud model was not asked
    # a new session starts with its own allowance
    run2, cloud2, _, _ = _session(config, tmp_path, per_session=4, instance="per-session")
    run2(CMD)
    assert len(cloud2.calls) == 2


def test_the_daily_limit_holds_across_sessions(config, tmp_path):
    for _ in range(3):
        storage.bump_counter(COUNTER, instance="daily")     # three calls already today
    run, cloud, local, _ = _session(config, tmp_path, daily=3, instance="daily")
    assert run(CMD) == "<<model>>" and cloud.calls == []


def test_without_a_local_model_cowrie_answers(config, tmp_path):
    run, cloud, _, cowrie = _session(config, tmp_path, per_session=1, local=False, instance="no-local")
    run(CMD)
    n = len(cloud.calls)
    run(CMD)
    assert len(cloud.calls) == n
    assert cowrie.calls and cowrie.calls[-1][0].startswith("python3")


def test_zero_means_no_limit(config, tmp_path):
    run, cloud, local, _ = _session(config, tmp_path, instance="unlimited")
    for _ in range(5):
        run(CMD)
    assert len(cloud.calls) == 10 and local.calls == []
