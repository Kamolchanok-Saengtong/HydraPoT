"""
shell/session.py — one SSH session's command handler.

Session builds everything a single session needs; the SSH server calls it for
each command (make_command_handler() returns one). This is the ASSEMBLY POINT: it
constructs the per-session objects from shell/ and wires them together. The steps
a command runs through are mixins in shell/session_steps/, one module per stage.

    fs         FakeFS        where am I, what path, who owns this file
    sw         Software      what is installed
    tracker    StateTracker  what changed after a command
    responders Responders    answers computed without a model
    link       CowrieLink    talking to the container
    routing    Routing       does this need a model at all
    telemetry  Telemetry     writing it down

WHY ONE PER SESSION. Each SSH connection gets its own SYSTEM_STATE, so two
attackers never see each other's files, installs or working directory. Every
object above holds that dict by reference. This is also why they are built here
rather than imported as module-level singletons.

handle() splits a line into commands; _handle_one() runs each through named
steps -- _bash_syntax, _from_state, _forced_arm, _local_tool, _route,
_computed, _ask -- carrying the command in a Turn. Command flow, in order --
each step can answer and stop:

    1  responders / static   realism: cd, chmod, uname, systemctl, top, vim
    2  _reaches_a_model      SECURITY BOUNDARY. False -> "command not found",
                             no prompt is ever built. ~15% get past here.
    3  detector              optional, logging only, decides nothing (~66ms)
    4  PromptManager._guard  sanitize + isolate the command AND file content
    5  base_prompt.txt       soft: asks the model to stay in character
    6  _llm_send             validate the answer -> re-roll once -> Cowrie.
                             Never a refusal: that tells the attacker.

config and the two model agents arrive as ARGUMENTS, not module globals, so the
dependency is visible and a test can build a session without importing main.
"""
import secrets
import time
from datetime import datetime, timezone

from agent_manager.cowrie_agent import CowrieAgent
from threat_intel.mitre_mapper import tag as mitre_tag

from shell.state.fakefs import FakeFS
from shell.state.tracker import StateTracker
from shell.commands.responders import Responders
from shell.agents.cowrie_link import CowrieLink
from shell.agents.telemetry import Telemetry
from shell.agents.needs_model import Routing
from shell.commands.execution import Executor
from shell.agents.gate import Gate
from shell.agents.model_call import ModelCalls
from shell.agents.budget import CloudBudget
from shell.commands import compound
from shell.commands.expansion import expand_for_cowrie
from shell.state.restore import restore_previous_visits
from shell.session_steps.prompts import PromptSteps
from shell.session_steps.cowrie import CowrieSteps
from shell.session_steps.syntax import SyntaxStep
from shell.session_steps.state import StateSteps
from shell.session_steps.local_tools import LocalToolStep
from shell.session_steps.routing import RoutingSteps
from shell.session_steps.answer import AnswerSteps
from shell.session_steps.user import UserSteps
from dataclasses import dataclass
from typing import Callable

from shell.session_setup import (_state_snapshot, build_fi_manager,
                                 build_prompt_manager, build_rulecore, build_software,
                                 build_state, parse_command)

@dataclass
class Turn:
    """One command on its way through _handle_one's steps."""
    cmd: str              # as typed
    actual: str           # what runs: sudo and env-var prefixes removed
    base: str             # its first word
    lookup: str           # that word without a path, for "is it installed"
    busybox: bool
    fi: int
    t_start: float
    write: Callable | None
    force: str | None     # an experiment arm; None in production
    cloud_routed: bool = False


class Session(PromptSteps, CowrieSteps, SyntaxStep, StateSteps, LocalToolStep,
              RoutingSteps, AnswerSteps, UserSteps):
    """One SSH session: the per-session objects and the steps a command runs through.

    Callable: session(cmd, write_fn, read_fn) answers one line. The steps live in
    shell/session_steps/; every attribute they use is set here.
    """

    def __init__(self, cowrie: CowrieAgent, config, ondevice=None, cloud=None,
                 src_ip: str = "?", public_ip: str = "?",
                 plugins=None, sri_max_events: int = 10, sync_state: bool = True,
                 capture_cost: bool = False, username: str = "root",
                 store: str = "sqlite", store_dir: str = "", conn: dict = None):
        self.cowrie = cowrie
        self.config = config
        self.ondevice = ondevice
        self.cloud = cloud
        self.src_ip = src_ip
        self.public_ip = public_ip
        self.plugins = plugins
        self.sri_max_events = sri_max_events
        self.sync_state = sync_state
        self.capture_cost = capture_cost
        self.username = username
        self.store = store
        self.store_dir = store_dir
        self.conn = conn

        self.EDITORS     = {"vim", "vi", "nano", "emacs"}
        self.INTERACTIVE = ("adduser", "useradd", "userdel")

        # The time keeps IDs sorted; the suffix keeps two logins in the same second
        # apart. Without it they shared an ID and their commands merged into one session.
        self.SESSION_ID = f"{datetime.now():%Y%m%d_%H%M%S}_{secrets.token_hex(2)}"
        self.INSTANCE = getattr(getattr(self.config, "honeypot", None),
                                "instance_name", "default")
        print(f"[HydraPot] New session {self.SESSION_ID} from {self.src_ip}")

        self.fi_manager = build_fi_manager(self.config, self.sri_max_events, self.store, self.store_dir, self.INSTANCE)
        if self.plugins:
            self.plugins.apply_fi_rules(self.fi_manager.scorer)

        self.register, self.SYSTEM_STATE, self.processes = build_state(self.config, self.username, self.src_ip, self.conn)

        self.sw = build_software(self.config, self.SYSTEM_STATE)

        self.prompt_manager = build_prompt_manager(self.config, self.fi_manager, self.SYSTEM_STATE, self.sw, self.sync_state)
        self.session = []

        # Directories that exist with nothing tracked under them: config.yaml
        # system_state.known_dirs. Holds SYSTEM_STATE by reference, so it always
        # reads the live values as the session mutates them.
        self.fs = FakeFS(self.SYSTEM_STATE, username=self.username,
                         known_dirs=self.config.system_state.get("known_dirs", []))

        self.routing = Routing(self.SYSTEM_STATE, self.fs, self.sw)
        self.executor = Executor(self.SYSTEM_STATE, self.fs, self.config.honeypot.arch)
        self.gate = Gate(resolve=self.fs.resolve)
        self.generator, self.profile, self.materializer, self.rulecore, self._suite = build_rulecore(
            self.config, self.register, self.SYSTEM_STATE, self.fs, self.sw, self.processes, self.username)
        # Every model call goes through here: the guardrail's validator and detector.
        self.models = ModelCalls(self.config, capture_cost=self.capture_cost, gate=self.gate,
                                 register=self.register, src_ip=self.src_ip,
                                 session_id=self.SESSION_ID)
        ccfg = self.config.agents.cloud
        self.budget = CloudBudget(getattr(ccfg, "daily_call_limit", 0),
                                  getattr(ccfg, "session_call_limit", 0), instance=self.INSTANCE)
        self.models.cloud, self.models.budget = self.cloud, self.budget

        self._READERS = ("cat", "head", "tail", "grep", "stat", "wc", "du", "ls", "less", "more")

        self.tracker = StateTracker(self.SYSTEM_STATE, self.fs, self.sw,
                                    expand=lambda c: expand_for_cowrie(c, self.rulecore.expansion))

        self._units = []

        self.responders = Responders(self.SYSTEM_STATE, self.fs, self.tracker,
                                     host=self.config.honeypot, probe=self._cowrie_dir_exists,
                                     units=self._unit_facts,
                                     boot=lambda: self.rulecore._boot_ns() / 1e9)

        self.link = CowrieLink(self.cowrie, fallback=self._answer_without_cowrie,
                               on_degrade=self._count_degradation, sync_state=self.sync_state)
        self.link.tracker = self.tracker          # lets link.catch_up() read state + deltas
        self.models.link = self.link              # a persona break falls back to Cowrie

        # ── a returning attacker finds what they left ──────────────────────────
        restore_previous_visits(self.config, self.store, self.src_ip, self.INSTANCE,
                                self.SESSION_ID, self.register, self.rulecore,
                                self.link, self.SYSTEM_STATE, self.username)

        self.telemetry = Telemetry(
            self.SESSION_ID, src_ip=self.src_ip, public_ip=self.public_ip,
            instance=self.INSTANCE,
            store=self.store, store_dir=self.store_dir,
            session_dir=getattr(getattr(self.config, "logging", None), "session_dir", ""),
            tag=mitre_tag,
            export=(self.plugins.export_event if self.plugins else None))
        self.register.writer = self.telemetry.record_state

        self.motd = lambda: self.rulecore.motd(self.config.honeypot.os)

        # `su`, `sudo -u` and `exit` change who the commands run as; the SSH layer owns the prompt
        self.switch_user = self._switch_user
        self.user_info = lambda name: self.SYSTEM_STATE["users"].get(name)
        self.is_sudoer = lambda name: name == "root" or name in (
            self.SYSTEM_STATE["groups"].get("sudo") or {}).get("members", [])
        self.models.handle = self
        self.forced = False
        # Production's own prompt assembly, so Part A's standalone arm can send the
        # real prompt rather than rebuild one that matches. See _build_agent_prompt.
        self.build_agent_prompt = self._build_agent_prompt

    def _finish(self, cmd, agent, output, fi_score, t_start, streamed=False, trusted=False):
        # Gate every non-deterministic answer before the attacker sees it.
        # `trusted` answers are computed from the register itself (rule core,
        # Layer 0): the paper's Algorithm 1 sends only the LLM through the gate.
        # Streamed output has already been sent; forced arms measure the raw agent.
        if not streamed and not self.forced and not trusted:
            output = self.rulecore.patch(parse_command(cmd)[0], output or "")
            output, successor = self.gate.check_text(
                self.register.inst, parse_command(cmd)[0], output or "", agent,
                before=self.register.before)
            self.register.adopt(successor)
            self.register.note("gate", self.gate.log[-1])
        self.last_agent  = agent
        self.state_size  = len(self.SYSTEM_STATE["files"]) + len(self.SYSTEM_STATE["installed"])
        self.state_snapshot = _state_snapshot(self.SYSTEM_STATE)
        latency_ms = (time.time() - t_start) * 1000
        # fi/method from handle() -- one score per command, see the note at
        # the scorer.score() call there.
        self.fi_manager.process(command=cmd, output=output, agent=agent,
                                session_id=self.SESSION_ID, fi=fi_score,
                                method=getattr(self, "fi_method", None))
        self.session.append({"cmd": cmd, "agent": agent, "response": output})
        self.telemetry.record(cmd, agent, output, fi_score, latency_ms)
        self.register.flush()
        return ("", "") if streamed else (output, "")

    def _handle_one(self, cmd: str, write_fn, read_fn, force_agent: str | None = None):
        if cmd.strip() == "fi status":
            self.fi_manager.status()
            return "", ""

        t_start  = time.time()
        self.last_usage = None
        # Tag every state change this command makes with its sequence number
        self.register.begin(len(self.session), cmd)
        self.forced = force_agent is not None
        if force_agent is None and cmd.strip().startswith("sudo "):
            self.rulecore.note_sudo(cmd.strip()[5:])

        actual_cmd, actual_base, lookup_base, from_busybox = parse_command(cmd)
        fi_score, fi_method = self.fi_manager.scorer.score(actual_cmd)
        # kept on the session: _finish() logs it, and callers read it like last_usage
        self.fi_method = fi_method
        t = Turn(cmd, actual_cmd, actual_base, lookup_base, from_busybox, fi_score,
                 t_start, write_fn, force_agent)
        done = self._bash_syntax(t)
        if done is not None:
            return done

        # each step answers and stops, or returns None to pass the command on
        tracked_path = self.fs.locally_owned(t.actual)
        t.cloud_routed = self._routes_to_cloud(t)

        for answer in (self._from_state, self._forced_arm, self._local_tool):
            done = answer(t)
            if done is not None:
                return done

        agent, needs_llm = self._route(t, tracked_path)
        done = self._computed(t, agent, needs_llm)
        if done is not None:
            return done
        return self._ask(t, agent, needs_llm)

    def _now(self):
        return datetime.fromtimestamp(self.register.now_ns() / 1e9, tz=timezone.utc)

    def _record_exit(self, out) -> bool:
        """Did the command succeed? Kept as $? for the next one."""
        # the rule core knows its own exit status; anything else is judged from its text
        ok = (self.rulecore.status == 0) if self.rulecore.handled_last else not compound.failed(out)
        rc = self.rulecore
        rc.last_exit = (rc.status if rc.handled_last and rc.status is not None
                        else 0 if ok else 127 if "command not found" in (out or "") else 1)
        return ok

    def handle(self, cmd: str, write_fn, read_fn, force_agent: str | None = None):
        """One line can hold several commands (`a && b ; c`): run them in order.

        Forced experiment arms keep measuring one raw command."""
        if force_agent is None:
            self.rulecore.note(cmd)            # bash numbers the whole line, whatever it holds
        parts = compound.split(compound.strip_comment(cmd)) if force_agent is None else None
        if parts is None:
            if force_agent is not None:
                return self._handle_one(cmd, write_fn, read_fn, force_agent)
            streamed = []
            self.rulecore.handled_last = False
            out, err = self._handle_one(cmd, lambda d: (streamed.append(d), write_fn(d)), read_fn, None)
            self.responders.service_seen(parse_command(cmd)[0], out or "".join(streamed))
            self._record_exit(out or "".join(streamed))
            return out, err
        outputs, ok = [], True
        for text, op in parts:
            if not compound.runs(op, ok):
                continue
            verdict = self.rulecore.test_status(text)
            if verdict is not None:       # `test` / `[ ]` print nothing, only a status
                ok = verdict
                self.rulecore.last_exit = 0 if ok else 1
                continue
            streamed = []
            self.rulecore.handled_last = False
            out, _ = self._handle_one(text, streamed.append, read_fn, None)
            out = out or "".join(streamed)
            self.responders.service_seen(parse_command(text)[0], out)
            if out:
                outputs.append(out.rstrip("\n"))
            ok = self._record_exit(out)
        return "\n".join(outputs), ""

    def __call__(self, cmd: str, write_fn, read_fn, force_agent: str | None = None):
        return self.handle(cmd, write_fn, read_fn, force_agent)


def make_command_handler(cowrie: CowrieAgent, config, ondevice=None, cloud=None,
                         src_ip: str = "?", public_ip: str = "?",
                         plugins=None, sri_max_events: int = 10, sync_state: bool = True,
                         capture_cost: bool = False, username: str = "root",
                         store: str = "sqlite", store_dir: str = "", conn: dict = None):
    """The callable that answers one SSH session's commands. See Session."""
    return Session(cowrie, config, ondevice, cloud, src_ip, public_ip, plugins, sri_max_events,
                   sync_state, capture_cost, username, store, store_dir, conn)
