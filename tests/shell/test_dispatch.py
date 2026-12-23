"""
Golden tests for dispatch: for each command, who answered, what it printed, and
what was sent to Cowrie or a model.

test_golden.py checks what the attacker sees. This adds the agent each command is
logged as and a short hash of every prompt, so moving code in shell/session.py
cannot quietly change routing, the prompt, or the guardrail's retry. Same
workflow: UPDATE_GOLDEN=1 pytest tests/shell, then review the diff.
"""
import hashlib
import os

import pytest

from tests.shell.harness import StubAgent

GOLDEN_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "golden")

NATURAL = [
    "notarealcmd", "sudo notarealcmd", "busybox nosuchapplet", "python3 --version",
    "python3 -c 'print(1)'", "vim --version", "vim notes.txt", "nano",
    "useradd -s /bin/sh bob", "id bob", "userdel bob", "id bob", "adduser",
    "passwd", "sed -i s/a/b/ /etc/hosts", "find / -name '*.conf'",
    "LC_ALL=C ls /tmp", "X=1", ">/tmp/empty", "# a comment", "echo 'unterminated",
    "touch /tmp/x1", "mkdir /tmp/d1", "mv /tmp/x1 /tmp/x2", "cat /tmp/x2",
    "echo '#!/bin/sh' > /tmp/s.sh", "echo 'echo hi from script' >> /tmp/s.sh",
    "chmod +x /tmp/s.sh", "bash /tmp/s.sh", "/tmp/s.sh", "./nothere.sh",
    "apt install -y nosuchpkg", "apt-get install -y htop", "htop --version",
    "systemctl stop ssh", "systemctl status ssh", "service ssh start",
    "uname -a", "cd /nonexistent", "unset FOO", "traceroute 8.8.8.8",
    "git clone https://example.com/x.git", "ls -la /root",
]

FORCED = [
    ("cloud", "cat /etc/os-release"), ("on_device", "cat /etc/passwd"),
    ("cowrie", "cd /tmp"), ("on_device", "chmod +x x"), ("cloud", "X=1"),
]


def _h(call):
    return hashlib.sha1(repr(call).encode()).hexdigest()[:10]


def _step(s, cmd, force=None):
    c0, m0 = len(s.cowrie.calls), len(s.model.calls)
    out, err = s.handle(cmd, s.term.write, s.term.read, force) if force else \
        s.handle(cmd, s.term.write, s.term.read)
    shown = s.term.take() + (out or "") + (err or "")
    lines = [f"$ {cmd}" + (f"   (forced {force})" if force else "") +
             f"   [{s.handle.last_agent}]", shown.rstrip("\n")]
    for call in s.cowrie.calls[c0:]:
        lines.append(f"  -> cowrie {call[0]!r}")
    for call in s.model.calls[m0:]:
        lines.append(f"  -> model {_h(call)}")
    return lines


def _check(name, text):
    path = os.path.join(GOLDEN_DIR, f"{name}.txt")
    if os.environ.get("UPDATE_GOLDEN"):
        with open(path, "w", newline="") as f:
            f.write(text)
        pytest.skip(f"wrote {path}")
    assert os.path.exists(path), "no golden file; run UPDATE_GOLDEN=1 pytest tests/shell"
    with open(path, newline="") as f:
        assert text == f.read()


def test_natural_dispatch(new_session):
    s = new_session()
    lines = []
    for cmd in NATURAL:
        lines += _step(s, cmd)
    _check("dispatch_natural", "\n".join(lines) + "\n")


def test_forced_arms(new_session):
    s = new_session()
    lines = []
    for force, cmd in FORCED:
        lines += _step(s, cmd, force)
    _check("dispatch_forced", "\n".join(lines) + "\n")


class _BreaksOnce(StubAgent):
    """A model that answers like a chatbot first, then like a terminal."""

    def __init__(self, replies):
        super().__init__("model")
        self.replies = list(replies)

    def send(self, *args):
        self.calls.append(args)
        return self.replies.pop(0) if self.replies else "<<model>>"


def test_persona_break(new_session):
    """A model answer that breaks character never reaches the attacker: Cowrie answers."""
    s = new_session(model=_BreaksOnce(["I'm sorry, as an AI language model I cannot run that."]))
    lines = _step(s, "python3 -c 'print(42)'")
    assert "AI" not in lines[1]
    _check("dispatch_persona_break", "\n".join(lines) + "\n")
