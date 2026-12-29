"""
Drive one fake SSH session without Cowrie, a model, or the production database.

The agents are stubs that answer with a marker naming who was asked, so a test
sees both WHAT the attacker got and WHERE the command was routed:

    <<cowrie:uname -a>>     the command fell through to the Cowrie container
    <<model>>               a model agent (on-device or cloud) was asked

Everything else in an answer was produced by the shell itself.
"""
import random
import types


class StubAgent:
    """Stands in for CowrieAgent and both model agents."""

    def __init__(self, kind):
        self.kind = kind
        self.available = True
        self.generation = 0        # CowrieAgent bumps this on reconnect
        self.shell = types.SimpleNamespace(send=lambda *a, **k: None)
        self.calls = []
        self.replies = {}          # cmd -> what Cowrie prints, for a test that needs a real answer

    def _connect(self):
        return None

    def _collect_until_prompt(self, *a, **k):
        return ""

    def disconnect(self):
        return None

    def send(self, *args):
        self.calls.append(args)
        if len(args) == 1:                      # cowrie: send(cmd) -> (out, err)
            return self.replies.get(args[0], f"<<cowrie:{args[0]}>>\n"), ""
        return "<<model>>"                      # model: send(system, user) -> str

    def send_streaming(self, cmd, write_fn, delay=None):
        self.calls.append((cmd,))
        out = self.replies.get(cmd, f"<<cowrie:{cmd}>>\n")
        write_fn(out)
        return out, ""

    def send_with_usage(self, system_prompt, user_prompt):
        self.calls.append((system_prompt, user_prompt))
        return "<<model>>", None


class Terminal:
    def __init__(self):
        self.buf = []

    def write(self, s):
        self.buf.append(s if isinstance(s, str) else s.decode(errors="replace"))

    def read(self, *a, **k):
        return ""

    def take(self):
        out = "".join(self.buf)
        self.buf.clear()
        return out


class Session:
    """One login. run(cmd) returns what the attacker's terminal showed."""

    def __init__(self, config, store_dir, username="root", seed=1234, store="json", model=None, conn=None):
        from shell import session as _session

        random.seed(seed)
        self.cowrie = StubAgent("cowrie")
        self.model = model or StubAgent("model")
        self.term = Terminal()
        self.handle = _session.make_command_handler(
            self.cowrie, config, ondevice=self.model, cloud=self.model,
            src_ip="203.0.113.7", public_ip="203.0.113.7", plugins=None,
            username=username, store=store, store_dir=str(store_dir),
            **({"conn": conn} if conn else {}))

    def run(self, cmd):
        out, err = self.handle(cmd, self.term.write, self.term.read)
        streamed = self.term.take()
        return streamed + (out or "") + (err or "")
