"""Where the config comes from: the template everyone gets (config/), an
operator's own (config/local/, never in git), or the older single config.yaml."""
import dataclasses
import os

import pytest

from core import config_loader as cl

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A repo with a template: behaviour + a host with one user and one decoy."""
    monkeypatch.delenv("HYDRAPOT_CONFIG", raising=False)
    monkeypatch.setattr(cl, "CONFIG_PATH", str(tmp_path / "config.yaml"))
    monkeypatch.setattr(cl, "TEMPLATE_DIR", str(tmp_path / "config"))
    monkeypatch.setattr(cl, "LOCAL_DIR", str(tmp_path / "config/local"))
    _write(tmp_path / "config/hydrapot.yaml",
           "honeypot:\n  port: 2223\n  instance_name: default\n"
           "agents:\n  cowrie: {enabled: true}\n  cloud: {enabled: true, model: m1}\n")
    _write(tmp_path / "config/machine/machine.yaml",
           "host:\n  hostname: web-01\n  kernel: 5.4.0-216-generic\n"
           "system_state:\n  users:\n    alice: {uid: 1001, gid: 1001, home: /home/alice, shell: /bin/bash}\n")
    _write(tmp_path / "config/machine/files.yaml",
           "filesystem:\n  base: cowrie/base/fs.pickle\n  dirs:\n    /srv/www: {uid: 33}\n")
    return tmp_path


def test_the_template_alone_is_a_whole_config(repo):
    c = cl.load_config()
    assert c.honeypot.port == 2223 and c.honeypot.hostname == "web-01"
    assert c.honeypot.kernel == "5.4.0-216-generic"
    assert "alice" in c.system_state["users"]
    assert cl.read_raw()["filesystem"]["dirs"] == {"/srv/www": {"uid": 33}}


def test_your_own_settings_change_only_what_they_name(repo):
    _write(repo / "config/local/hydrapot.yaml", "honeypot:\n  port: 2299\nagents:\n  cloud: {model: m2}\n")
    c = cl.load_config()
    assert c.honeypot.port == 2299 and c.agents.cloud.model == "m2"
    assert c.agents.cloud.enabled and c.agents.cowrie.enabled     # the rest from the template
    assert c.honeypot.hostname == "web-01"                        # no machine of your own: template's


def test_your_own_machine_replaces_the_template_host_whole(repo):
    """Merged, the template's users and decoys would leak into your host."""
    _write(repo / "config/local/machine/machine.yaml",
           "host:\n  hostname: db-07\nsystem_state:\n  users:\n    pg: {uid: 113, gid: 120, home: /var/lib/postgresql, shell: /bin/bash}\n")
    _write(repo / "config/local/machine/files.yaml", "filesystem:\n  dirs:\n    /var/lib/postgresql: {uid: 113}\n")
    c = cl.load_config()
    assert c.honeypot.hostname == "db-07" and c.honeypot.kernel != "5.4.0-216-generic"
    assert "alice" not in c.system_state["users"] and "pg" in c.system_state["users"]
    assert "/srv/www" not in cl.read_raw()["filesystem"]["dirs"]
    assert c.honeypot.port == 2223                                # behaviour still from the template


def test_a_single_config_yaml_still_wins(repo):
    _write(repo / "config.yaml", "honeypot:\n  hostname: legacy-box\n  port: 2400\n")
    c = cl.load_config()
    assert (c.honeypot.hostname, c.honeypot.port) == ("legacy-box", 2400)
    assert cl.config_files() == [str(repo / "config.yaml")]


def test_hydrapot_config_points_at_another_config(repo, monkeypatch):
    other = repo / "elsewhere"
    _write(other / "hydrapot.yaml", "honeypot:\n  port: 2500\n")
    monkeypatch.setenv("HYDRAPOT_CONFIG", str(other))
    assert cl.load_config().honeypot.port == 2500


def test_a_broken_file_stops_with_its_name_not_defaults(repo, capsys):
    _write(repo / "config/local/hydrapot.yaml", "honeypot: [port: 1\n")
    with pytest.raises(SystemExit):
        cl.load_config()
    assert "config/local/hydrapot.yaml is not valid YAML" in capsys.readouterr().out


def test_the_stamp_follows_every_file(repo):
    before = cl.config_stamp()
    _write(repo / "config/local/hydrapot.yaml", "honeypot:\n  port: 2299\n")
    assert cl.config_stamp() != before and len(cl.config_stamp()) == len(before) + 1


def test_the_gpu_server_example_is_a_whole_host():
    """Copied over config/machine/, the example must load on its own."""
    import shutil
    import tempfile
    d = tempfile.mkdtemp()
    shutil.copytree(os.path.join(ROOT, "config", "examples", "gpu-server"), os.path.join(d, "machine"))
    c = cl.load_config(d)
    assert c.honeypot.hostname == "dgx-h100-02"
    assert c.system_state.get("users") and cl.read_raw(d)["filesystem"]["dirs"]
    shutil.rmtree(d)


def test_both_layouts_build_the_same_config(repo):
    """The single file and the split folder are two spellings of one config."""
    single = repo / "single.yaml"
    _write(single, "honeypot:\n  port: 2223\n  instance_name: default\n  hostname: web-01\n"
                   "  kernel: 5.4.0-216-generic\n"
                   "agents:\n  cowrie: {enabled: true}\n  cloud: {enabled: true, model: m1}\n"
                   "system_state:\n  users:\n    alice: {uid: 1001, gid: 1001, home: /home/alice, shell: /bin/bash}\n"
                   "filesystem:\n  base: cowrie/base/fs.pickle\n  dirs:\n    /srv/www: {uid: 33}\n")
    assert dataclasses.asdict(cl.load_config(str(single))) == dataclasses.asdict(cl.load_config())
    assert cl.read_raw(str(single)) == cl.read_raw()


def test_write_setting_goes_to_your_own_config_and_keeps_comments(repo):
    """The Honey Router's approve and onboarding switch settings this way."""
    _write(repo / "config/local/hydrapot.yaml", "honeypot:\n  port: 2299    # mine\n")
    path = cl.write_setting({"routing": {"mode": "smart_router"}, "agents": {"cloud": {"model": "m9"}}})
    assert path == str(repo / "config/local/hydrapot.yaml")
    text = open(path).read()
    assert "# mine" in text
    c = cl.load_config()
    assert (c.routing.mode, c.agents.cloud.model, c.honeypot.port) == ("smart_router", "m9", 2299)
    assert c.agents.cloud.enabled                                 # the rest of cloud from the template
