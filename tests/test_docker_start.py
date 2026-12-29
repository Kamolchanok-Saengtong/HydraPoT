"""The one-command Docker start: a fresh clone has no model and no key, and the
container must come up with what it can run instead of restarting forever."""
from types import SimpleNamespace

from cli import preflight
from core.config_loader import load_config


def _config(on_device=True, cloud=True, mode="smart_router", cowrie=True):
    agent = lambda on: SimpleNamespace(enabled=on, mode="local", model="x/y-GGUF")
    return SimpleNamespace(
        agents=SimpleNamespace(cowrie=SimpleNamespace(enabled=cowrie),
                               on_device=agent(on_device), cloud=agent(cloud)),
        routing=SimpleNamespace(mode=mode))


def test_agents_that_cannot_run_are_turned_off_and_named(monkeypatch):
    monkeypatch.setattr(preflight, "local_model_problem", lambda c: "no llama-cpp\nfix")
    monkeypatch.setattr(preflight, "ollama_problem", lambda c: None)
    monkeypatch.setattr(preflight, "cloud_key_problem", lambda c: "no key\nfix")
    env, notes = preflight.docker_overrides(_config())
    assert env == {"HYDRAPOT_AGENTS_OFF": "on_device,cloud"}
    assert notes == ["on-device model off: no llama-cpp", "cloud model off: no key"]


def test_cowrie_is_switched_on_when_nothing_else_could_answer(monkeypatch):
    """The committed config.yaml has Cowrie off; with both models off too, an
    unknown command printed nothing instead of "command not found"."""
    monkeypatch.setattr(preflight, "local_model_problem", lambda c: "no llama-cpp")
    monkeypatch.setattr(preflight, "ollama_problem", lambda c: None)
    monkeypatch.setattr(preflight, "cloud_key_problem", lambda c: "no key")
    monkeypatch.setattr(preflight, "router_problem", lambda c: None)
    env, notes = preflight.docker_overrides(_config(cowrie=False))
    assert env == {"HYDRAPOT_AGENTS_OFF": "on_device,cloud", "HYDRAPOT_AGENTS_ON": "cowrie"}
    assert notes[-1].startswith("Cowrie on")


def test_load_config_can_switch_an_agent_on(monkeypatch):
    monkeypatch.setenv("HYDRAPOT_AGENTS_ON", "cowrie")
    assert load_config().agents.cowrie.enabled


def test_an_untrained_router_falls_back_to_the_fi_table(monkeypatch):
    monkeypatch.setattr(preflight, "local_model_problem", lambda c: "no llama-cpp")
    monkeypatch.setattr(preflight, "ollama_problem", lambda c: None)
    monkeypatch.setattr(preflight, "cloud_key_problem", lambda c: None)
    monkeypatch.setattr(preflight, "router_problem", lambda c: "not trained\nfix")
    env, notes = preflight.docker_overrides(_config())
    assert env == {"HYDRAPOT_AGENTS_OFF": "on_device", "HYDRAPOT_ROUTING_MODE": "user_control"}
    assert notes[-1] == "routing by the FI table: not trained"


def test_nothing_changes_when_everything_can_run(monkeypatch):
    for name in ("local_model_problem", "ollama_problem", "cloud_key_problem", "router_problem"):
        monkeypatch.setattr(preflight, name, lambda c: None)
    assert preflight.docker_overrides(_config()) == ({}, [])


def test_load_config_applies_the_overrides(monkeypatch):
    monkeypatch.setenv("HYDRAPOT_AGENTS_OFF", "on_device,cloud")
    monkeypatch.setenv("HYDRAPOT_ROUTING_MODE", "user_control")
    c = load_config()
    assert not c.agents.on_device.enabled and not c.agents.cloud.enabled
    assert c.routing.mode == "user_control"


def test_main_keeps_the_host_hp_run_was_given(monkeypatch):
    """main() used to reload config.yaml and drop --host 0.0.0.0, so the
    container's SSH port was unreachable from outside it."""
    import main
    c = load_config()
    c.honeypot.host = "0.0.0.0"
    seen = {}

    class Stop(Exception):
        pass

    def stop(cfg_used):
        seen["host"] = cfg_used.honeypot.host
        raise Stop
    monkeypatch.setattr(main, "PluginManager", lambda: stop(main.config))
    try:
        main.main(c)
    except Stop:
        pass
    assert seen["host"] == "0.0.0.0"


def test_first_admin_is_made_once(monkeypatch, tmp_path):
    monkeypatch.setenv("HYDRAPOT_DASHBOARD_SESSION_DB", str(tmp_path / "users.db"))
    from hydrasentinel import auth
    auth._reset_store()
    password = auth.first_admin()
    assert password and len(password) >= int(auth.cfg().min_password_length)
    assert auth.authenticate("admin", password)
    assert auth.first_admin() is None          # a restart must not make or print another
