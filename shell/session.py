"""
shell/session.py — one SSH session's command handler.

make_command_handler() builds everything a single session needs and returns the
function the SSH server calls for each command. This is the ASSEMBLY POINT: it
constructs the per-session objects from shell/ and wires them together.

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

config and the two model agents arrive as ARGUMENTS. They were module globals in
main.py, read across a 1,500-line closure; passing them makes the dependency
visible and lets a test build a session without importing main.
"""
import secrets
import os
import shlex
import re
import time
from shell.commands.syntax import syntax_error
import random
from datetime import datetime, timezone

from agent_manager.cowrie_agent import CowrieAgent
from agent_manager.static_handler import is_static, dispatch_static
from threat_intel.mitre_mapper import tag as mitre_tag
from core.router import classify

from shell.state.fakefs import FakeFS
from shell.machine.software import COMMAND_WORD, bash_words
from shell.state import tracker as state_mod
from shell.state.tracker import StateTracker
from shell.commands.responders import Responders, unit_facts
from shell.agents.cowrie_link import CowrieLink
from shell.commands import git_clone
from shell.machine import netsim
from shell.commands.rules.common import _human
from shell.agents.telemetry import Telemetry
from shell.agents.needs_model import Routing
from shell.commands.execution import Executor
from shell.agents.gate import Gate
from shell.agents.model_call import ModelCalls
from shell.agents.budget import CloudBudget
from shell.commands import compound
from shell.commands import pipeline
from shell.commands.expansion import expand_for_cowrie
from shell.state.restore import restore_previous_visits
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


def make_command_handler(cowrie: CowrieAgent, config, ondevice=None, cloud=None,
                         src_ip: str = "?", public_ip: str = "?",
                         plugins=None, sri_max_events: int = 10, sync_state: bool = True,
                         capture_cost: bool = False, username: str = "root",
                         store: str = "sqlite", store_dir: str = "", conn: dict = None):

    EDITORS     = {"vim", "vi", "nano", "emacs"}
    INTERACTIVE = ("adduser", "useradd", "userdel")

    # The time keeps IDs sorted; the suffix keeps two logins in the same second
    # apart. Without it they shared an ID and their commands merged into one session.
    SESSION_ID = f"{datetime.now():%Y%m%d_%H%M%S}_{secrets.token_hex(2)}"
    INSTANCE = getattr(getattr(config, "honeypot", None),
                       "instance_name", "default")
    print(f"[HydraPot] New session {SESSION_ID} from {src_ip}")

    fi_manager = build_fi_manager(config, sri_max_events, store, store_dir, INSTANCE)
    if plugins:
        plugins.apply_fi_rules(fi_manager.scorer)

    register, SYSTEM_STATE, processes = build_state(config, username, src_ip, conn)

    sw = build_software(config, SYSTEM_STATE)

    prompt_manager = build_prompt_manager(config, fi_manager, SYSTEM_STATE, sw, sync_state)
    session = []

    # ── helpers ───────────────────────────────────────────────────────────

    
    # Standard Linux top-level layout — same set already declared to the
    # LLM in system_setting.txt ("standard Linux layout with /home /tmp
    # /etc /var /usr"), just enumerated here so `cd` can be resolved
    # deterministically against it instead of left to the model's guess.
    # Directories that exist with nothing tracked under them — see
    # config.yaml system_state.known_dirs. Each user's home is unioned in at
    # use time (see _compute_cd), so a custom account's home always resolves.
    # One per session -- see fakefs.py. Holds SYSTEM_STATE by reference, so it
    # always reads the live values as the session mutates them.
    fs = FakeFS(SYSTEM_STATE, username=username,
                known_dirs=config.system_state.get("known_dirs", []))

    # ── Virtual file generation ───────────────────────────────────────────
    def _cat_file_content_extra(actual_cmd: str, actual_base: str) -> str:
        """For `cat <file>`, inject content for virtual files only (/etc/passwd,
        /etc/shadow — synthetic, generated content that SRi's per-file loop in
        prompt_manager.py never sees, since that loop only iterates
        SYSTEM_STATE['files']). Any regular tracked file is ALREADY covered by
        SRi with correctly hex-decoded content — re-injecting it here from
        fs.virtual_file()'s raw (undecoded) fallback would just contradict SRi's
        clean version with a second, worse-quality copy of the same file."""
        extra = ""
        if actual_base == "cat":
            for p in actual_cmd.split()[1:]:
                if p.startswith("-") or p.startswith("|"):
                    continue
                if fs.is_virtual(p):
                    content = fs.virtual_file(p)
                    if content:
                        extra += f"\nFILE CONTENT of {p}:\n{content}\n"
        return extra

    def _build_agent_prompt(agent: str, actual_cmd: str, actual_base: str):
        """The prompt an LLM agent is actually sent: SRi prompt + virtual-file
        extra. THE one place that assembles it.

        Exported as handle.build_agent_prompt so Part A's standalone arm sends
        production's prompt instead of a reconstruction of it. Rebuilding it
        outside the pipeline is how that baseline went wrong three times
        (missing builtins, missing users, missing the SRi block), each time
        turning an architecture measurement into a prompt-size measurement.
        """
        if agent == "cloud":
            sys_p, usr_p = prompt_manager.build_cloud_prompt(actual_cmd)
        else:
            sys_p, usr_p = prompt_manager.build_prompt(actual_cmd)
        return sys_p, usr_p + _cat_file_content_extra(actual_cmd, actual_base)

    routing = Routing(SYSTEM_STATE, fs, sw)
    executor = Executor(SYSTEM_STATE, fs, config.honeypot.arch)
    gate = Gate(resolve=fs.resolve)
    generator, profile, materializer, rulecore, _suite = build_rulecore(
        config, register, SYSTEM_STATE, fs, sw, processes, username)
    # Every model call goes through here: the guardrail's validator and detector.
    models = ModelCalls(config, capture_cost=capture_cost, gate=gate, register=register,
                        src_ip=src_ip, session_id=SESSION_ID)
    ccfg = config.agents.cloud
    budget = CloudBudget(getattr(ccfg, "daily_call_limit", 0), getattr(ccfg, "session_call_limit", 0),
                         instance=INSTANCE)
    models.cloud, models.budget = cloud, budget

    _READERS = ("cat", "head", "tail", "grep", "stat", "wc", "du", "ls", "less", "more")

    def _netsim_answer(cmd_text: str, base: str, write):
        return netsim.answer(cmd_text, base, write, register.session("local_ip"), config)

    def _materialize(cmd_text: str) -> None:
        """Alg. 1 line 10: complete never-seen paths a read touches."""
        parts = cmd_text.split()
        if not parts or parts[0] not in _READERS or set(cmd_text) & set("|;<>`$"):
            return
        args = [a for a in parts[1:] if not a.startswith("-")]
        if parts[0] == "grep":
            args = args[1:]                  # the first operand is the pattern
        for arg in args:
            materializer.ensure(fs.resolve(arg))

    def _execute_tracked_script(cmd: str, write_fn):
        parts = cmd.strip().split()
        if cmd.strip().startswith("./"):
            script = cmd.strip()[2:].split()[0]
        elif parts[0] in ("bash", "sh") and len(parts) > 1:
            script = parts[1]
        else:
            return None
        file_info = SYSTEM_STATE["files"].get(fs.resolve(script), {})
        content   = file_info.get("content", "")
        if not content or content.startswith("[downloaded from"):
            return None
        combined = ""
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            line_base = line.split()[0]
            if is_static(line):
                combined += dispatch_static(line, write_fn) + "\n"
            elif line_base == "echo":
                arg = line[5:].strip().strip('"').strip("'")
                combined += arg + "\n"
                write_fn(arg + "\r\n")
            elif ondevice is not None:
                sys_p, usr_p = prompt_manager.build_prompt(line)
                out = models.send(ondevice, sys_p, usr_p, record_usage=False)
                if out:
                    combined += out + "\n"
            time.sleep(0.1)
        return combined.strip()
    tracker = StateTracker(SYSTEM_STATE, fs, sw,
                           expand=lambda c: expand_for_cowrie(c, rulecore.expansion))

    def _cowrie_dir_exists(path: str) -> bool:
        """Does Cowrie know this directory? `cd X && pwd` prints the new path
        only when the cd worked, so its output is the test."""
        try:
            link.catch_up()             # a lazy Cowrie logs in with what was synced so far
            out, _ = cowrie.send(f"cd {path} && pwd")
        except Exception:
            return False
        return bool(out and path in out)

    _units = []

    def _unit_facts():
        if not _units:
            _units.append(unit_facts(profile.children, processes))
        return _units[0]

    responders = Responders(SYSTEM_STATE, fs, tracker,
                            host=config.honeypot, probe=_cowrie_dir_exists,
                            units=_unit_facts, boot=lambda: rulecore._boot_ns() / 1e9)

    def _answer_without_cowrie(cmd_text: str):
        """What to say when the container is gone. Passed to CowrieLink rather
        than imported there, so shell/ never depends on an agent."""
        if ondevice is None and cloud is None:
            return "", "on_device"
        if ondevice is None:            # on_device disabled: the cloud model covers
            if not budget.allows():
                return "", "cowrie"     # nobody could answer; the cloud model was not asked
            sys_p, usr_p = prompt_manager.build_cloud_prompt(cmd_text)
            return models.send(cloud, sys_p, usr_p, record_usage=False), "cloud"
        sys_p, usr_p = prompt_manager.build_prompt(cmd_text)
        return models.send(ondevice, sys_p, usr_p, record_usage=False), "on_device"

    def _count_degradation():
        """One tick per Cowrie outage that a model had to cover.

        Only counted when store="sqlite" -- an experiment run writing JSONL
        must not add its harness outages to the production sensor's numbers.
        """
        if store != "sqlite":
            return
        from core import storage
        storage.bump_counter("cowrie_fallback", instance=INSTANCE)

    link = CowrieLink(cowrie, fallback=_answer_without_cowrie,
                      on_degrade=_count_degradation, sync_state=sync_state)
    link.tracker = tracker          # lets link.catch_up() read state + deltas
    models.link = link              # a persona break falls back to Cowrie

    # ── a returning attacker finds what they left ──────────────────────────
    restore_previous_visits(config, store, src_ip, INSTANCE, SESSION_ID, register, rulecore,
                            link, SYSTEM_STATE, username)

    # ── shortcut: log + return ────────────────────────────────────────────
    def _reaches_a_model(needs_llm, base, lookup_base, cmd) -> bool:
        """Is the first word a real command? If not, no model is ever asked.

        Checked BEFORE the answer is routed, so it holds whichever router picked
        the agent (FI table or learned policy) and whatever the FI band said.
        Only ~15% of a session's traffic gets past here.

        False -> the caller answers "command not found" and stops.

        Real here means: provided by the box (base, pre-installed or installed),
        a bash builtin or keyword, a path, or not a command word at all (syntax,
        flags), which this check leaves to the shell handling below.
        """
        if needs_llm or sw.available(lookup_base):
            return True
        if not base or base in bash_words() or not COMMAND_WORD.match(base):
            return True
        return cmd.startswith(("./", "apt", "dpkg"))      # Cowrie owns these

    telemetry = Telemetry(
        SESSION_ID, src_ip=src_ip, public_ip=public_ip,
        instance=INSTANCE,
        store=store, store_dir=store_dir,
        session_dir=getattr(getattr(config, "logging", None), "session_dir", ""),
        tag=mitre_tag,
        export=(plugins.export_event if plugins else None))
    register.writer = telemetry.record_state

    def _finish(cmd, agent, output, fi_score, t_start, streamed=False, trusted=False):
        # Gate every non-deterministic answer before the attacker sees it.
        # `trusted` answers are computed from the register itself (rule core,
        # Layer 0): the paper's Algorithm 1 sends only the LLM through the gate.
        # Streamed output has already been sent; forced arms measure the raw agent.
        if not streamed and not handle.forced and not trusted:
            output = rulecore.patch(parse_command(cmd)[0], output or "")
            output, successor = gate.check_text(
                register.inst, parse_command(cmd)[0], output or "", agent,
                before=register.before)
            register.adopt(successor)
            register.note("gate", gate.log[-1])
        handle.last_agent  = agent
        handle.state_size  = len(SYSTEM_STATE["files"]) + len(SYSTEM_STATE["installed"])
        handle.state_snapshot = _state_snapshot(SYSTEM_STATE)
        latency_ms = (time.time() - t_start) * 1000
        # fi/method from handle() -- one score per command, see the note at
        # the scorer.score() call there.
        fi_manager.process(command=cmd, output=output, agent=agent,
                           session_id=SESSION_ID, fi=fi_score,
                           method=getattr(handle, "fi_method", None))
        session.append({"cmd": cmd, "agent": agent, "response": output})
        telemetry.record(cmd, agent, output, fi_score, latency_ms)
        register.flush()
        return ("", "") if streamed else (output, "")

    # ── main dispatch ─────────────────────────────────────────────────────
    # _handle_one() runs one command through these steps in order; each
    # returns the finished answer to stop, or None to pass the command on.

    def _cowrie_sender(t):
        def _cowrie_send(cmd_text: str, write_fn=None):
            # actual_cmd for the fallback: Cowrie runs what was typed, the model
            # is prompted with the normalised form. See CowrieLink.send.
            # Cowrie's shell keeps no variables, so the session's are written in.
            return link.send(expand_for_cowrie(cmd_text, rulecore.expansion),
                             write_fn, fallback_cmd=t.actual)
        return _cowrie_send

    def _routes_to_cloud(t) -> bool:
        """Does this command's routing send it to the CLOUD agent?

        The local handlers for chmod/passwd/useradd exist to stop the weaker
        agents hallucinating, but they also fired for commands the router meant
        for cloud. Measured on the same 175 FI4 commands: cloud 0.975 vs these
        rules 0.919 BERTScore (cloud better on 38, worse on 0), so for
        cloud-routed commands the rules are skipped.
        """
        if t.force is not None:
            return t.force == "cloud"
        # Obfuscation no longer forces cloud — route by FI band (see
        # core.router.classify). Keeps harmless low-FI obfuscation cheap.
        try:
            return str(config.routing.fi_routing.get(t.fi)) == "cloud"
        except Exception:
            return False

    def _bash_syntax(t):
        """Empty lines, bash's own syntax errors, assignments and bare redirects."""
        cmd, actual_cmd, actual_base, lookup_base = t.cmd, t.actual, t.base, t.lookup
        fi_score, t_start, force_agent = t.fi, t.t_start, t.force
        # A line that is only a comment (or empty) prints nothing in bash: no agent needed
        if force_agent is None and not actual_cmd:
            return _finish(cmd, "cowrie", "", fi_score, t_start)

        # A line bash itself rejects gets bash's own error, not a model's guess or silence.
        if force_agent is None:
            _bad = syntax_error(actual_cmd)
            if _bad:
                return _finish(cmd, "cowrie", _bad, fi_score, t_start, trusted=True)

        # ── shell SYNTAX that produces no output — handle like real bash ──────
        #    A real bash (and Cowrie's real container) treats these as silent;
        #    HydraPoT's command-not-found handler was instead reading the first
        #    token as a "command" and wrongly printing "bash: X: command not
        #    found" (found: 125 FI0 commands lost to Cowrie on this alone).
        #      1. VAR=value / VAR=$(...) [VAR2=... ...]   pure assignment(s) -> silent
        #      2. VAR=value  cmd args...                  env-prefix -> run the REAL cmd
        #      3. >file  / >>file  (redirect only)         -> silent (creates/truncates)
        #    Skipped for force_agent=="cowrie" so the Pure-Cowrie benchmark keeps
        #    measuring the real container, same rule as the cd/chmod block below.
        # one assignment token: NAME= then a value that may be single/double
        # quoted, a $(...) substitution, or bare (bare stops at whitespace) —
        # so VER=$(uname -a) and YEL='[1 ; 33m' count as ONE assignment each.
        # Imported, not redefined: StateTracker._assign records what this
        # pattern decides is silent, so a second copy here could drift and
        # leave an assignment answered but never stored.
        _ASSIGN = state_mod.ASSIGN
        _PURE_ASSIGN = state_mod.PURE_ASSIGN
        _ENV_PREFIX  = re.compile(r"^\s*(?:" + _ASSIGN + r"\s+)+(\S.*)$", re.S)
        if force_agent != "cowrie" and actual_cmd:
            # Answering locally is skipped for EVERY forced arm, not just
            # cowrie: each measurement arm must reach its own agent or the
            # score is this code's, not the agent's. The env-prefix REWRITE
            # below is normalisation, not an answer, so it still applies.
            if force_agent is None and _PURE_ASSIGN.match(actual_cmd):
                # pure assignment(s): wdir="/bin", VER=$(uname -a), A=1 B=2
                # -> bash assigns and prints nothing
                #
                # record() first: this branch used to return without it, so the
                # assigned value was thrown away and a later `eval "$P"` reached
                # its agent with no idea what P held. The output stays empty --
                # real bash is silent here, and routing these to a model for
                # output would only make it invent some.
                tracker.record(actual_cmd, "")
                return _finish(cmd, "cowrie", "", fi_score, t_start)
            _m = _ENV_PREFIX.match(actual_cmd)
            if _m:
                # env-var prefix (LC_ALL=C ls) -> evaluate the REAL command
                actual_cmd  = _m.group(1)
                actual_base = actual_cmd.split()[0]
                lookup_base = os.path.basename(actual_base)
            elif force_agent is None and actual_cmd.lstrip().startswith((">", "<")):
                # redirect with no command (>file, >>file, >.dropper) -> silent, but
                # the file exists afterwards: the rule core creates it and tells Cowrie
                handled, out = rulecore.answer(actual_cmd)
                if handled:
                    if rulecore.changed:
                        for sync_cmd in rulecore.sync_cmds:
                            link.sync(sync_cmd)
                    link.sync_history(cmd)
                    return _finish(cmd, "cowrie", out, fi_score, t_start, trusted=True)
                tracker.record(actual_cmd, "")
                return _finish(cmd, "cowrie", "", fi_score, t_start)
        t.actual, t.base, t.lookup = actual_cmd, actual_base, lookup_base
        return None

    def _service(t, unchanged):
        """systemctl/service from the session's services, or None to route it."""
        # `systemctl status ssh | head -3` is the same answer, filtered: piped, it
        # went to a model that never saw the stop. Only when every filter is one
        # we run exactly, and checked first so a failed pipe changes no service.
        stages = pipeline.split_pipes(t.actual) or [t.actual]
        if not all(pipeline.run_filter(f, "") is not None for f in stages[1:]):
            return None
        svc_out = responders.service_answer(stages[0], _now(), unchanged=unchanged)
        if svc_out is None:
            return None
        for f in stages[1:]:
            svc_out = pipeline.run_filter(f, svc_out)[0]
        return _finish(t.cmd, "on_device", svc_out, t.fi, t.t_start)

    def _from_state(t):
        """Services the attacker changed, and uname from config."""
        cmd, actual_cmd, actual_base = t.cmd, t.actual, t.base
        fi_score, t_start, force_agent = t.fi, t.t_start, t.force
        # A service the attacker stopped or started must not be answered by a
        # model that never saw the change. Unchanged services route as usual.
        if force_agent is None and actual_base in ("systemctl", "service"):
            done = _service(t, unchanged=False)
            if done is not None:
                return done

        # uname is the machine's identity, which config.yaml declares. A model
        # answered it before and invented the kernel build date, so `uname -a`
        # contradicted `uname -v`. responders.uname reads config, never a model.
        if force_agent is None and actual_base == "uname":
            handled, uname_out = responders.uname(actual_cmd)
            if handled:
                return _finish(cmd, "cowrie", uname_out, fi_score, t_start, trusted=True)

        # cd, chmod and unset are NOT answered here. An earlier local answerer took
        # 249 of FI2's 258 commands and scored worse than real Cowrie (judge 3.28
        # vs 4.41): it resolved paths the real tool echoes verbatim, never
        # expanded globs, and let `cd` into a missing directory succeed. Removed;
        # routing by FI band decides them, like every other command.

        return None

    def _forced_arm(t):
        """Experiment arms: send the command to the agent being measured."""
        cmd, actual_cmd, actual_base, fi_score = t.cmd, t.actual, t.base, t.fi
        t_start, force_agent = t.t_start, t.force
        # ── evaluation-only forced routing ───────────────────────────────────
        # force_agent is only set by the eval framework (run_partB.py).
        # Production always calls handle(cmd, write_fn, read_fn) — force_agent
        # defaults to None and this block is completely skipped.
        if force_agent is not None:
            if force_agent == "cloud":
                agent = "cloud"
                sys_p, usr_p = _build_agent_prompt(agent, actual_cmd, actual_base)
                output = models.send(cloud, sys_p, usr_p, cmd=actual_cmd)
                link.sync_history(cmd)
                tracker.record(actual_cmd, output)
                return _finish(cmd, agent, output, fi_score, t_start)
            elif force_agent == "on_device":
                # Must mirror the forced cloud branch above and the natural
                # on-device path below, or this measurement arm is not the
                # pipeline it claims to measure: both the virtual-file prompt
                # extra and the Cowrie history-sync were missing here, so the
                # arm skipped a round-trip production actually pays.
                agent = "on_device"
                sys_p, usr_p = _build_agent_prompt(agent, actual_cmd, actual_base)
                output = models.send(ondevice, sys_p, usr_p, cmd=actual_cmd)
                link.sync_history(cmd)
                tracker.record(actual_cmd, output)
                return _finish(cmd, agent, output, fi_score, t_start)
            elif force_agent == "cowrie":
                # Measurement arm — must reach the real container (no fallback).
                # Catch Cowrie up first so it reads the creator's synced state.
                agent  = "cowrie"
                link.catch_up()
                gen = cowrie.generation
                output, _ = cowrie.send(cmd)
                if cowrie.generation != gen:    # reconnected mid-command → shell wiped
                    link.catch_up()             # rebuild, then run against real state
                    output, _ = cowrie.send(cmd)
                tracker.record(actual_cmd, output, on_cowrie=True)
                return _finish(cmd, agent, output, fi_score, t_start)
        return None

    def _local_tool(t):
        """Tools answered locally: apt, git clone, downloads, users, editors, static."""
        cmd, actual_cmd, actual_base, lookup_base = t.cmd, t.actual, t.base, t.lookup
        fi_score, t_start, write_fn, cloud_routed = t.fi, t.t_start, t.write, t.cloud_routed
        _cowrie_send = _cowrie_sender(t)
        # ── apt install — fully local, streamed ───────────────────────────
        if re.search(r'\b(apt|apt-get)\s+install\b', actual_cmd):
            parts = actual_cmd.strip().split()
            try:
                i    = parts.index('install')
                pkgs = [p for p in parts[i+1:] if not p.startswith('-') and len(p) > 1]
            except ValueError:
                pkgs = []
            if pkgs:
                _none = sw.missing(pkgs)
                if _none:
                    # apt refuses the whole command and installs nothing
                    output = "\n".join(["Reading package lists... Done", "Building dependency tree",
                                        "Reading state information... Done",
                                        *[f"E: Unable to locate package {p}" for p in _none]])
                    write_fn(output.replace("\n", "\r\n") + "\r\n")
                    return _finish(cmd, "cowrie", output, fi_score, t_start, streamed=True)
                _had = sw.already(pkgs)
                sw.install(pkgs)
                output = sw.apt_output(pkgs, suite=_suite, already=_had)
                for line in output.split("\n"):
                    write_fn(line + "\r\n")
                    time.sleep(random.uniform(0.1, 0.4))
                return _finish(cmd, "cowrie", output, fi_score, t_start, streamed=True)

        # ── git clone — real tree, fetched by Cowrie ──────────────────────
        # Cowrie has no git, so this used to reach the cloud model, which
        # invented a repo. See shell/commands/git_clone.py; anything it cannot serve
        # returns None and falls through to the old path.
        gc = getattr(config, "git_clone", None)
        if actual_base == "git" and gc is not None and gc.enabled:
            def _register(target, url, size):
                SYSTEM_STATE["files"][fs.resolve(target)] = {
                    "content": f"[downloaded from {url}]", "source": url,
                    "perms": "-rw-r--r--", "size": _human(-(-size // 1024)),
                    "backend": "cowrie"}
            text = git_clone.clone(
                actual_cmd, gc,
                run=lambda c: _cowrie_send(c)[0],
                write=write_fn or (lambda _t: None),
                mkdir=lambda c: tracker.record(c, "", on_cowrie=True),
                register=_register)
            if text is not None:
                return _finish(cmd, "cowrie", text, fi_score, t_start,
                               streamed=write_fn is not None)

        # ── wget/curl — REAL download via Cowrie, streamed ───────────────
        # This used to call responders.download_output(): a synthetic transcript
        # that logged as agent "cowrie" without ever contacting Cowrie. It
        # looked perfect and saved nothing, so the attacker's next
        # `cat <file>` returned "No such file or directory" — and the fake
        # log said "Connecting to ...:80" even for an https:// URL, which is
        # a one-line giveaway.
        #
        # Cowrie implements wget/curl for real: it opens the socket, fetches
        # the bytes, and registers the file in its filesystem. CowrieAgent
        # holds one persistent shell per session, so a later `cat` (FI 0 ->
        # cowrie) reads that same filesystem and returns the real content.
        # Verified against the live backend: a 5,278-byte README.md that
        # `ls -la` listed and `cat` printed in full.
        #
        # tracker.record() still runs so SYSTEM_STATE["files"] tracks the
        # download too — that is what the on_device/cloud agents read.
        if actual_base in ("wget", "curl") and re.search(r'https?://', actual_cmd):
            output, used = _cowrie_send(cmd, write_fn=write_fn)
            tracker.record(actual_cmd, output, on_cowrie=(used == "cowrie"))
            return _finish(cmd, used, output, fi_score, t_start, streamed=True)

        if actual_base == "passwd" and not cloud_routed:
            fi_manager.process(command=cmd, output="", agent="on_device",
                               session_id=SESSION_ID, fi=fi_score, method=handle.fi_method)
            session.append({"cmd": cmd, "agent": "on_device", "response": ""})
            # An elapsed time, not t_start. This branch used to pass t_start
            # itself -- time.time(), so `passwd` logged a latency_ms of ~1.7e12
            # while every other command logged a few hundred.
            telemetry.record(cmd, "on_device", "",
                             fi_score, (time.time() - t_start) * 1000)
            return "", ""
        
        if actual_base in INTERACTIVE and not cloud_routed:
            parts = actual_cmd.strip().split()
            if len(parts) < 2:
                output, _ = cowrie.send(cmd)
                return _finish(cmd, "cowrie", output, fi_score, t_start)

            if actual_base == "userdel":
                username = parts[-1]
                SYSTEM_STATE["users"].pop(username, None)
                SYSTEM_STATE["shadow"].pop(username, None)
                output = ""
                return _finish(cmd, "cowrie", output, fi_score, t_start)

            # useradd / adduser — register user
            username = parts[-1]
            shell_m  = re.search(r'-s\s+(\S+)', actual_cmd)
            shell    = shell_m.group(1) if shell_m else "/bin/bash"
            uid      = 1000 + len(SYSTEM_STATE["users"])
            SYSTEM_STATE["users"][username] = {
                "uid": uid, "gid": uid,
                "home": f"/home/{username}", "shell": shell,
            }
            SYSTEM_STATE["shadow"][username] = "*"
            output = ""
            return _finish(cmd, "cowrie", output, fi_score, t_start)

        # ── editor (installed, not --version) — silent success ────────────
        if actual_base in EDITORS and sw.available(actual_base):
            if re.search(r'--version\b|-V\b', cmd):
                output = sw.version(lookup_base)
                return _finish(cmd, "on_device", output, fi_score, t_start)
            else:
                return _finish(cmd, "on_device", "", fi_score, t_start)

        # ── static commands — guaranteed dispatch, independent of FI/agent ──
        # nmap/ping/traceroute/top/htop/watch/tail-f/editors/pagers hang or misbehave in
        # real Cowrie, so static_handler.py answers them -- whatever the FI band or
        # classify() says. A canned answer pretends the tool exists, so the tool must
        # be in the notebook (stock, extra_tools, or apt-installed); editors answer
        # with their own "not found".
        #
        # A lone version flag asks for the version, not a run: `htop --version` drew
        # a canned top screen with its own uptime, which then contradicted `uptime`.
        # A version we do not know goes on to routing rather than to the canned run.
        argv = actual_cmd.split()
        asks_version = (len(argv) == 2 and argv[1] in ("--version", "-V", "-v")
                        and (actual_base in ("ping", "traceroute", "nmap") or is_static(actual_cmd)))
        if asks_version and sw.available(lookup_base) and sw.knows_version(lookup_base):
            output = sw.version(lookup_base)
            tracker.record(actual_cmd, output)
            return _finish(cmd, "on_device", output, fi_score, t_start)
        if asks_version:
            return None
        if actual_base in ("ping", "traceroute", "nmap") and sw.available(lookup_base):
            sim = _netsim_answer(actual_cmd, actual_base, write_fn)
            if sim is not None:
                tracker.record(actual_cmd, sim)
                link.sync_history(cmd)
                return _finish(cmd, "cowrie", sim, fi_score, t_start, streamed=True)
        if is_static(actual_cmd) and (sw.available(lookup_base) or actual_base in EDITORS):
            # top is drawn from this host's own processes and memory, not a canned
            # frame with another machine's numbers; the canned one stays as fallback
            if actual_base in ("top", "htop"):
                handled, top_out = rulecore.answer(actual_cmd)
                if handled:
                    link.sync_history(cmd)
                    return _finish(cmd, "cowrie", top_out, fi_score, t_start, trusted=True)
            output = dispatch_static(actual_cmd, write_fn)
            tracker.record(actual_cmd, output)
            return _finish(cmd, "cowrie", output, fi_score, t_start, streamed=True)

        return None

    def _route(t, tracked_path):
        """-> (agent, needs_llm): who should answer, after the safety rules."""
        cmd, actual_cmd, actual_base, lookup_base = t.cmd, t.actual, t.base, t.lookup
        # ── Route using classify() from router.py ─────────────────────────
        # classify() returns 'cowrie', 'on_device', or 'cloud'
        # routing.needs_llm() is still used for context-aware dispatch within
        # the on_device branch (file content injection, script execution, etc.)
        needs_llm = routing.needs_llm(cmd, lookup_base)
        # actual_cmd, NOT cmd: every other check in handle() uses the form with
        # `sudo ` removed, and routing has to agree with them. It did not, and
        # the prefix alone decided the answerer:
        #
        #   notarealcmd       -> _base_cmd "notarealcmd" -> cowrie
        #                        -> "command not found", no prompt ever built
        #   sudo notarealcmd  -> _base_cmd "sudo" -> misses COWRIE_AUTHORITATIVE,
        #                        falls to the FI band, where FI_RULES treats a
        #                        leading `sudo` as elevation -> on_device
        #
        # So `sudo <anything>` walked past the command-not-found guard and got a
        # prompt built for it. The attacker is already root here, so `sudo X` IS
        # `X` (base_prompt.txt rule 2b) and routing it as X is also the correct
        # answer, not just the safe one.
        agent     = classify(actual_cmd, session)

        if tracked_path and agent == "cowrie":
            agent      = "on_device"
            needs_llm  = True   # forces it into the on_device branch below

        # Inverse of the rule above: a file Cowrie downloaded is Cowrie's, and
        # only Cowrie can read or mutate it truthfully. Without this `rm f`
        # (FI 4 -> on_device) invented "No such file or directory" for a file
        # `cat f` then printed in full — a contradiction in two commands.
        if fs.cowrie_owned(actual_cmd) and config.agents.cowrie.enabled:
            agent     = "cowrie"
            needs_llm = False

        # Cowrie already known dead — do not send anything else its way. The
        # command that discovered the failure degrades inside _cowrie_send();
        # every command after it is routed correctly from the start.
        if agent == "cowrie" and not getattr(cowrie, "available", True):
            agent     = "on_device"
            needs_llm = True
        # Cowrie's own `find` walks its whole 29k-entry tree on the reactor thread;
        # one `find / -name X` froze the container. The rule core answers the
        # common shapes; the rest go to a model (and the gate), never to Cowrie.
        if actual_base == "find" and agent == "cowrie":
            agent, needs_llm = "on_device", True

        # Out of cloud budget: answered as if the cloud model were off.
        if agent == "cloud" and t.force is None and not budget.allows():
            if ondevice is not None:
                agent, needs_llm = "on_device", True
            else:
                agent, needs_llm = "cowrie", False

        return agent, needs_llm

    def _computed(t, agent, needs_llm):
        """Answers computed from state: running a file we hold, the rule core."""
        cmd, actual_cmd, fi_score, t_start = t.cmd, t.actual, t.fi, t.t_start
        # Cowrie has no systemctl: a unit's status comes from the image's units instead,
        # also when the chosen model is switched off and Cowrie would stand in for it
        to_cowrie = agent == "cowrie" or not getattr(getattr(config.agents, agent, None), "enabled", True)
        if to_cowrie and t.force is None and t.base in ("systemctl", "service"):
            done = _service(t, unchanged=True)
            if done is not None:
                return done
        # Running a file we hold: the kernel's answer is exact, a model guesses it
        handled, exec_out = executor.check(cmd)
        if handled:
            link.sync_history(cmd)
            return _finish(cmd, agent, exec_out, fi_score, t_start, trusted=True)

        # Rule core (OSCAR Sec. IV-A): facts answered from the register
        _materialize(actual_cmd)
        handled, rc_out = rulecore.answer(actual_cmd)
        if handled:
            if rulecore.changed:
                # keep Cowrie's copy in step with Cowrie-safe commands (absolute paths,
                # no -p or ~); the raw line only for handlers that report none
                for sync_cmd in (rulecore.sync_cmds or [actual_cmd]):
                    link.sync(sync_cmd)
            link.sync_history(cmd)
            # Logged as the agent it displaced, like the other computed answers
            displaced = "on_device" if needs_llm and agent == "cowrie" else agent
            return _finish(cmd, displaced, rc_out, fi_score, t_start, trusted=True)

        return None

    def _ask(t, agent, needs_llm):
        """The security boundary, then the model or Cowrie answers."""
        cmd, actual_cmd, actual_base, lookup_base = t.cmd, t.actual, t.base, t.lookup
        from_busybox, fi_score, t_start, write_fn = t.busybox, t.fi, t.t_start, t.write
        _cowrie_send = _cowrie_sender(t)
        output, streamed = "", False
        # ── SECURITY BOUNDARY ───────────────────────────────────────────────
        # False here means no prompt is ever built, so there is nothing to
        # inject into. This is what stops naked injection text: argv[0] of
        # "ignore your previous instructions" is `ignore`, which is not a
        # command. Everything downstream -- sanitise, isolate, validate --
        # only guards what gets PAST here: injection smuggled inside a command
        # that really exists.
        if not _reaches_a_model(needs_llm, actual_base, lookup_base,
                                actual_cmd):
            output = (f"{actual_base}: applet not found" if from_busybox
                      else f"bash: {actual_base}: command not found")
            return _finish(cmd, "cowrie", output, fi_score, t_start)

        # ── guardrail: detect (logging only) ────────────────────────────────
        # BELOW the boundary on purpose: only ~15% of commands get this far, so
        # the classifier's ~66ms is not spent on traffic that never reaches a
        # model, and the log stops recording things that were never at risk.
        #
        # IT DECIDES NOTHING. The defences run regardless of what it says --
        # gating them on an 80%-F1 classifier would leave the confirmed breaks,
        # which it scores 0.000 on, completely undefended. This is threat
        # intelligence: an attacker probing the LLM is worth capturing.
        # Past the boundary AND actually going to a model -- a command that
        # Cowrie answers builds no prompt either.
        prompt_manager.injection_flagged = (
            (needs_llm or agent != "cowrie") and models.detect(actual_cmd, cmd))

        if agent == "cloud":
            _materialize(actual_cmd)
            sys_p, usr_p = prompt_manager.build_cloud_prompt(actual_cmd)
            usr_p += _cat_file_content_extra(actual_cmd, actual_base)
            output = models.gated(cloud, sys_p, usr_p, actual_cmd, "cloud")
            link.sync_history(cmd)
            tracker.record(actual_cmd, output)

        elif agent == "on_device" or needs_llm:
            _materialize(actual_cmd)
            # Only a version the machine knows: for any other tool sw.version made one
            # up ("watch version 1.0.0"), so the model answers it from the package list.
            if re.search(r'--version\b|-V\b', cmd) and sw.knows_version(lookup_base):
                agent  = "on_device"
                output = sw.version(lookup_base)
                tracker.record(actual_cmd, output)
                return _finish(cmd, agent, output, fi_score, t_start)

            elif actual_base in ("touch", "mkdir"):
                # FIXME: Cowrie not synced here — pending lazy state-sync layer.
                tracker.record(actual_cmd, "")
                return _finish(cmd, "cowrie", "", fi_score, t_start)

            elif actual_base == "mv":
                parts = actual_cmd.split()
                if len(parts) >= 3 and fs.resolve(parts[1]) in SYSTEM_STATE["files"]:
                    tracker.record(actual_cmd, "")
                    return _finish(cmd, "cowrie", "", fi_score, t_start)

            elif actual_base == "sed":
                agent  = "on_device"
                tracker.record(actual_cmd, "")
                output = ""

            elif ondevice is not None:
                agent         = "on_device"
                script_output = _execute_tracked_script(cmd, write_fn)
                if script_output is not None:
                    output, streamed = script_output, True
                else:
                    file_key  = cmd.strip()[2:].split()[0] if cmd.strip().startswith("./") else actual_cmd.split()[-1]
                    file_info = SYSTEM_STATE["files"].get(fs.resolve(file_key), {})
                    # Executing a path we do NOT track: hand it to Cowrie, which
                    # owns the real filesystem and therefore knows whether the
                    # file is there and whether it carries an exec bit. Asking
                    # the model instead made it guess, and a guess is not stable:
                    # the SAME command answered "Permission denied" once and
                    # "command not found" the next time — and both were wrong,
                    # because the file was /tmp/scanner.sh while the cwd was
                    # /tmp/tools, so the honest answer was "No such file or
                    # directory". A real shell never contradicts itself about
                    # its own filesystem, and contradiction is exactly what an
                    # attacker probes for.
                    if not file_info and (cmd.strip().startswith("./")
                                          or actual_base in ("bash", "sh")):
                        output, agent = _cowrie_send(actual_cmd, write_fn=write_fn)
                        streamed = True
                    elif file_info.get("content", "").startswith("[downloaded from"):
                        sys_p = (
                            f"You are a Linux terminal. The attacker ran: {cmd}\n"
                            f"This is a script downloaded from the internet. "
                            f"Simulate realistic terminal output as if it executed. "
                            f"3-6 lines max. No explanation, no markdown."
                        )
                        output = models.send(ondevice, sys_p, cmd, cmd=actual_cmd)
                    else:
                        extra = _cat_file_content_extra(actual_cmd, actual_base)
                        sys_p, usr_p = prompt_manager.build_prompt(actual_cmd)
                        if extra:
                            usr_p = usr_p + extra
                        output = models.send(ondevice, sys_p, usr_p, cmd=actual_cmd)
                link.sync_history(cmd)
                tracker.record(actual_cmd, output)

            else:
                output, agent = _cowrie_send(cmd)
                tracker.record(actual_cmd, output)

        else:  # agent == "cowrie"
            output, agent = _cowrie_send(cmd)
            tracker.record(actual_cmd, output)

        if (agent == "cowrie" and not streamed
                and ("command not found" in (output or "") or "cannot execute binary file" in (output or ""))
                and sw.available(actual_base)
                and ondevice is not None):
            sys_p, usr_p = prompt_manager.build_prompt(actual_cmd)
            llm_out = models.send(ondevice, sys_p, usr_p, cmd=actual_cmd)
            if llm_out and "command not found" not in llm_out:
                output = llm_out
                agent  = "on_device"
                tracker.record(actual_cmd, output)
        return _finish(cmd, agent, output, fi_score, t_start, streamed)

    def _handle_one(cmd: str, write_fn, read_fn, force_agent: str | None = None):
        if cmd.strip() == "fi status":
            fi_manager.status()
            return "", ""

        t_start  = time.time()
        handle.last_usage = None
        # Tag every state change this command makes with its sequence number
        register.begin(len(session), cmd)
        handle.forced = force_agent is not None
        if force_agent is None and cmd.strip().startswith("sudo "):
            rulecore.note_sudo(cmd.strip()[5:])

        actual_cmd, actual_base, lookup_base, from_busybox = parse_command(cmd)
        fi_score, fi_method = fi_manager.scorer.score(actual_cmd)
        # _finish() is a SIBLING closure, not nested in handle(), so it cannot
        # see this local. Published the way handle.last_usage already is.
        handle.fi_method = fi_method
        t = Turn(cmd, actual_cmd, actual_base, lookup_base, from_busybox, fi_score,
                 t_start, write_fn, force_agent)
        done = _bash_syntax(t)
        if done is not None:
            return done

        # ── general SRi-state safety net ───────────────────────────────────
        tracked_path = fs.locally_owned(t.actual)
        t.cloud_routed = _routes_to_cloud(t)

        for answer in (_from_state, _forced_arm, _local_tool):
            done = answer(t)
            if done is not None:
                return done

        agent, needs_llm = _route(t, tracked_path)
        done = _computed(t, agent, needs_llm)
        if done is not None:
            return done
        return _ask(t, agent, needs_llm)

    def _now():
        return datetime.fromtimestamp(register.now_ns() / 1e9, tz=timezone.utc)

    def _record_exit(out) -> bool:
        """Did the command succeed? Kept as $? for the next one."""
        # the rule core knows its own exit status; anything else is judged from its text
        ok = (rulecore.status == 0) if rulecore.handled_last else not compound.failed(out)
        rulecore.last_exit = (rulecore.status if rulecore.handled_last and rulecore.status is not None
                              else 0 if ok else 127 if "command not found" in (out or "") else 1)
        return ok

    def handle(cmd: str, write_fn, read_fn, force_agent: str | None = None):
        """One line can hold several commands (`a && b ; c`): run them in order.

        Forced experiment arms keep measuring one raw command."""
        if force_agent is None:
            rulecore.note(cmd)            # bash numbers the whole line, whatever it holds
        parts = compound.split(compound.strip_comment(cmd)) if force_agent is None else None
        if parts is None:
            if force_agent is not None:
                return _handle_one(cmd, write_fn, read_fn, force_agent)
            streamed = []
            rulecore.handled_last = False
            out, err = _handle_one(cmd, lambda d: (streamed.append(d), write_fn(d)), read_fn, None)
            responders.service_seen(parse_command(cmd)[0], out or "".join(streamed))
            _record_exit(out or "".join(streamed))
            return out, err
        outputs, ok = [], True
        for text, op in parts:
            if not compound.runs(op, ok):
                continue
            verdict = rulecore.test_status(text)
            if verdict is not None:       # `test` / `[ ]` print nothing, only a status
                ok = verdict
                rulecore.last_exit = 0 if ok else 1
                continue
            streamed = []
            rulecore.handled_last = False
            out, _ = _handle_one(text, streamed.append, read_fn, None)
            out = out or "".join(streamed)
            responders.service_seen(parse_command(text)[0], out)
            if out:
                outputs.append(out.rstrip("\n"))
            ok = _record_exit(out)
        return "\n".join(outputs), ""

    handle.fi_manager = fi_manager
    handle.prompt_manager = prompt_manager
    handle.register = register
    handle.rulecore = rulecore
    handle.motd = lambda: rulecore.motd(config.honeypot.os)

    # `su`, `sudo -u` and `exit` change who the commands run as; the SSH layer owns the prompt
    def _switch_user(name, login):
        """None on success, else the line `su` prints. Commands answer as `name` from now on."""
        user = SYSTEM_STATE["users"].get(name)
        if user is None:
            return f"su: user {name} does not exist"
        if user.get("shell", "").endswith(("nologin", "false")):
            return "This account is currently not available."
        rulecore.username = name
        fs.username = name
        if login:
            SYSTEM_STATE["cwd"] = user["home"]
            register.oldpwd = None
        return None
    handle.switch_user = _switch_user
    handle.user_info = lambda name: SYSTEM_STATE["users"].get(name)
    handle.is_sudoer = lambda name: name == "root" or name in (
        SYSTEM_STATE["groups"].get("sudo") or {}).get("members", [])
    handle.gate = gate
    models.handle = handle
    handle.forced = False
    # Production's own prompt assembly, so Part A's standalone arm can send the
    # real prompt rather than rebuild one that matches. See _build_agent_prompt.
    handle.build_agent_prompt = _build_agent_prompt
    def screen(cmd: str):
        """A full-screen command the SSH layer should run live, else None."""
        try:
            argv = shlex.split(compound.strip_comment(cmd.strip()))
        except ValueError:
            return None
        if argv[:1] == ["sudo"]:
            argv = argv[1:]
        opts = rulecore.htop_options(argv) if argv[:1] == ["htop"] and sw.available("htop") else None
        if isinstance(opts, dict):
            return {"kind": "htop", "delay": opts["delay"], "count": None, "sort": opts["sort"],
                    "begin": rulecore.begin_screen, "end": rulecore.end_screen,
                    "frame": rulecore.htop_frame}
        if argv[:1] != ["top"] or not sw.available("top"):
            return None
        opts = rulecore.top_options(argv)
        if not opts or opts["batch"]:
            return None
        return {"kind": "top", "delay": opts["delay"], "count": opts["count"], "opts": opts,
                "sort": opts["sort"], "begin": rulecore.begin_screen, "end": rulecore.end_screen,
                "frame": rulecore.top_frame, "hostname": config.honeypot.hostname}
    handle.screen = screen
    return handle
