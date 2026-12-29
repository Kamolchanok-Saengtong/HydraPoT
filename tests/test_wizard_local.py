"""hp --init writes your own config into config/local/, as the difference from the
template; with the older single config.yaml in place it keeps writing that."""
import os
import shutil

import pytest
import yaml

from cli.wizard import build
from core import config_loader as cl

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def repo(tmp_path, monkeypatch):
    shutil.copytree(os.path.join(ROOT, "config"), tmp_path / "config",
                    ignore=shutil.ignore_patterns("local"))
    monkeypatch.delenv("HYDRAPOT_CONFIG", raising=False)
    monkeypatch.setattr(cl, "CONFIG_PATH", str(tmp_path / "config.yaml"))
    monkeypatch.setattr(cl, "TEMPLATE_DIR", str(tmp_path / "config"))
    monkeypatch.setattr(cl, "LOCAL_DIR", str(tmp_path / "config" / "local"))
    monkeypatch.setattr(build, "CONFIG_PATH", str(tmp_path / "config.yaml"))
    monkeypatch.setattr(build, "_default_routing_mode", lambda: "user_control")
    return tmp_path


def _answers(**honeypot):
    """What the quick setup builds from the template, with some answers changed."""
    existing = cl.read_raw()
    existing["honeypot"] = {**existing["honeypot"], **honeypot}
    cfg = build.build_default_config(existing)
    for key, value in existing.items():          # as setup_wizard does
        cfg.setdefault(key, value)
    return cfg


def test_only_what_differs_is_written(repo):
    template = cl.load_config()
    cfg = _answers(port=2299)
    build.save_config(cfg)
    mine = yaml.safe_load(open(repo / "config/local/hydrapot.yaml"))
    assert mine == {"honeypot": {"port": 2299}}
    assert not (repo / "config/local/machine").exists()       # the host did not change
    after = cl.load_config()
    assert after.honeypot.port == 2299 and after.agents == template.agents


def test_a_new_hostname_copies_the_host_and_sets_it_there(repo):
    build.save_config(_answers(hostname="web-prod-17"))
    m = repo / "config/local/machine"
    assert (m / "files.yaml").exists() and (m / "decoys" / "shop.env").exists()
    assert yaml.safe_load(open(m / "machine.yaml"))["host"]["hostname"] == "web-prod-17"
    assert "# The host HydraPoT pretends to be" in open(m / "machine.yaml").read()   # comments kept
    c = cl.load_config()
    assert c.honeypot.hostname == "web-prod-17" and "deploy" in c.system_state["users"]
    assert yaml.safe_load(open(repo / "config/machine/machine.yaml"))["host"]["hostname"] == "web-prod-01"


def test_starting_from_an_example(repo):
    example = os.path.join(cl.TEMPLATE_DIR, "examples", "gpu-server")
    existing = cl.read_raw()
    existing.update(build.host_of(example))
    existing["honeypot"]["hostname"] = "dgx-h100-31"
    cfg = build.build_default_config(existing)
    build.save_config(cfg, start_from=example)
    c = cl.load_config()
    assert c.honeypot.hostname == "dgx-h100-31" and c.system_state["hardware"]["gpus"]["count"] == 8
    assert "deploy" not in c.system_state["users"]


def test_a_rerun_keeps_your_comments_and_drops_what_matches_again(repo):
    build.save_config(_answers(port=2299, instance_name="dmz-web"))
    path = repo / "config/local/hydrapot.yaml"
    path.write_text(path.read_text().replace("  port: 2299", "  port: 2299    # my note"))
    build.save_config(_answers(port=2299, instance_name="default"))   # back to the template's
    text = path.read_text()
    assert "# my note" in text and "instance_name" not in text


def test_the_older_single_file_is_still_written(repo):
    (repo / "config.yaml").write_text("honeypot:\n  hostname: legacy\n  port: 2223\n")
    build.save_config({"honeypot": {"hostname": "legacy", "port": 2400}})
    assert yaml.safe_load(open(repo / "config.yaml"))["honeypot"]["port"] == 2400
    assert not (repo / "config/local").exists()


def test_every_install_gets_its_own_hostname():
    names = {build.varied_hostname("web-prod-01") for _ in range(40)}
    assert len(names) > 5 and all(n.startswith("web-prod-") and n != "web-prod-01" for n in names)


def test_the_choices_are_the_template_then_the_examples(repo):
    hosts = build.host_choices()
    assert [os.path.basename(d) for d, _ in hosts] == ["machine", "gpu-server"]
    assert hosts[0][1] == "web-prod-01" and hosts[1][1] == "dgx-h100-02"
