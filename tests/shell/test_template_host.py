"""The template everyone gets: config/hydrapot.yaml + config/machine/, a web server.

Its host is described by config alone, so a session must show that host and no
trace of another: its daemons, ports and hardware, and no GPU."""
import copy
import os
import re

import pytest

from core import router
from core.config_loader import load_config
from tests.shell.harness import Session

TEMPLATE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "config")


@pytest.fixture
def template(new_session, tmp_path, monkeypatch):
    """A session on the template with the cloud agent off: Cowrie answers alone, as
    in a Docker start with no API key. new_session supplies the pinned clock and tree."""
    monkeypatch.delenv("HYDRAPOT_CONFIG", raising=False)
    cfg = copy.deepcopy(load_config(TEMPLATE))
    cfg.agents.cloud.enabled = False
    monkeypatch.setattr(router, "_AGENTS_ENABLED", {"cowrie": True, "on_device": False, "cloud": False})
    monkeypatch.setattr(router, "_FI_ROUTING", {int(k): v for k, v in cfg.routing.fi_routing.items()})
    return Session(cfg, tmp_path / "template", conn={"local_ip": "10.20.0.14"})


def test_the_template_is_a_web_server():
    c = load_config(TEMPLATE)
    assert c.agents.cowrie.enabled and c.agents.cloud.enabled and not c.agents.on_device.enabled
    assert c.routing.mode == "user_control"
    assert "gpus" not in c.system_state["hardware"]
    assert c.honeypot.hostname == "web-prod-01"


def test_its_daemons_and_ports(template):
    s = template
    ps = s.run("ps aux")
    for daemon in ("nginx: master process", "nginx: worker process", "php-fpm: pool www", "/usr/sbin/mysqld"):
        assert daemon in ps
    assert "train.py" not in ps and "nvidia" not in ps        # the GPU host's processes stay out
    ss = s.run("ss -tlnp")
    for port in (":22 ", ":80 ", ":443 ", "127.0.0.1:3306 "):
        assert port in ss
    assert re.search(r"mysqld\",pid=688", ss)                 # the listener is the process ps shows


def test_its_hardware_and_no_gpu(template):
    s = template
    assert s.run("nproc").strip() == "4"
    assert "Gold 6248R" in s.run("lscpu")
    assert "command not found" in s.run("nvidia-smi")
    assert s.run("uname -n").strip() == "web-prod-01"


def test_useradd_with_cloud_off_answers_like_ubuntu(template):
    """The FI table sends useradd to cloud; with cloud off it went to Cowrie, whose
    useradd asks for a password and the session hung."""
    s = template
    assert s.run("useradd -m dave") == ""
    assert s.run("id dave").startswith("uid=1001(dave) gid=1001(dave)")   # one past deploy (1000)
    assert not any("useradd" in c[0] for c in s.cowrie.calls)


def test_passwd_and_shadow_are_read_from_the_accounts(tmp_path, new_session, monkeypatch):
    """A host with no starting_files of its own got the default's, which listed
    /etc/passwd and /etc/shadow with no content: only a model could read them, and
    with the models off `tail /etc/passwd` printed nothing."""
    import shutil
    import yaml
    shutil.copytree(TEMPLATE, tmp_path / "cfg")
    m = tmp_path / "cfg" / "machine" / "machine.yaml"
    doc = yaml.safe_load(m.read_text())
    del doc["system_state"]["starting_files"]
    m.write_text(yaml.safe_dump(doc, sort_keys=False))
    cfg = load_config(str(tmp_path / "cfg"))
    cfg.agents.cloud.enabled = False
    monkeypatch.setattr(router, "_AGENTS_ENABLED", {"cowrie": True, "on_device": False, "cloud": False})
    monkeypatch.setattr(router, "_FI_ROUTING", {int(k): v for k, v in cfg.routing.fi_routing.items()})
    s = Session(cfg, tmp_path / "s")
    assert s.run("tail -1 /etc/passwd") == "deploy:x:1000:1000:Deploy,,,:/home/deploy:/bin/bash"
    assert re.search(r"^sudo:x:27:deploy$", s.run("grep deploy /etc/group"), re.M)
    assert re.match(r"\d+ /etc/shadow$", s.run("wc -l /etc/shadow"))


def test_tilde_user_is_that_accounts_home(template):
    s = template
    assert s.run("echo ~deploy ~root ~nosuch '~deploy'") == "/home/deploy /root ~nosuch ~deploy"
    assert s.run("echo ~deploy/bin") == "/home/deploy/bin"
