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

handle() itself is dispatch and nothing else. Command flow, in order -- each
step can answer and stop:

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
import json
import os
import shlex
import re
import time
from guardrail.sanitizer import restore
from shell.commands.syntax import syntax_error
import random
from datetime import datetime, timezone

from agent_manager.cowrie_agent import CowrieAgent
from agent_manager.static_handler import is_static, dispatch_static
from prompt.fi_manager import FILogManager
from prompt.prompt_manager import PromptManager, _decode_echo_payload, _looks_binary
from threat_intel.mitre_mapper import tag as mitre_tag
from core import snapshot as image_snapshot
from core.router import classify

from shell.state.fakefs import FakeFS
from shell.machine.software import (COMMAND_WORD, Software, apt_index, bash_words, stock_command_paths,
                            stock_commands, stock_packages)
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
from shell.state.register import Register, SystemState
from shell.agents.gate import CONTRACT, Gate
from shell.state.procfs import Generator
from shell.commands.rulecore import RuleCore
from shell.commands import compound
from shell.state.profile import Materializer, Profile

# Candidates sampled per LLM turn before the gate falls back (Alg. 1, k)
GATE_CANDIDATES = 2
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_profile(config) -> Profile:
    """The filesystem design Cowrie serves (config.yaml filesystem.out)."""
    out = (getattr(config, "filesystem", None) or {}).get("out")
    if not out:
        return Profile()
    pickle_path = os.path.join(_PROJECT_ROOT, "plugins", out)
    return Profile(pickle_path, os.path.join(os.path.dirname(pickle_path), "honeyfs"))


def _load_processes(config) -> list:
    """The base process table named by config.yaml system_state.process_list.

    A daemon is listed only when the package that provides it is installed on this
    host (the stock image's packages plus system_state.extra_packages), so the
    process list cannot describe software `dpkg` says is absent. Kernel threads
    carry no package and are always there.
    """
    path = (config.system_state or {}).get("process_list")
    if not path:
        return []
    if not os.path.isabs(path):
        path = os.path.join(_PROJECT_ROOT, path)
    try:
        with open(path, encoding="utf-8") as fh:
            rows = json.load(fh)["processes"]
    except (OSError, ValueError, KeyError):
        return []
    st = config.system_state or {}
    have = {n.split(":")[0] for n in stock_packages(st.get("stock_packages"))}
    have |= set(st.get("extra_packages") or [])
    return [r for r in rows if not r.get("PACKAGE") or r["PACKAGE"] in have]


def _state_snapshot(state: dict, content_chars: int = 2000) -> dict:
    """JSON-serialisable SYSTEM_STATE for the Part C judge's state context.

    Binary content is marked (can't go in a JSON prompt); text is clipped.
    """
    files = {}
    for path, rec in state.get("files", {}).items():
        meta = {"perms": rec.get("perms"), "size": rec.get("size")}
        raw = rec.get("content")
        if raw:
            if rec.get("backend") == "cowrie":
                meta["content"] = "[real bytes held by Cowrie]"
            elif _looks_binary(raw):
                meta["content"] = "[binary data]"
            else:
                text = _decode_echo_payload(raw).decode("utf-8", "replace")
                meta["content"] = (text if len(text) <= content_chars
                                   else text[:content_chars] + "…[clipped]")
        files[path] = meta
    return {
        "cwd":       state.get("cwd"),
        "files":     files,
        "installed": sorted(state.get("installed", {})),
        "versions":  dict(state.get("versions", {})),
        "vars":      dict(state.get("vars", {})),
    }


def parse_command(cmd: str):
    """Raw input -> (actual_cmd, actual_base, lookup_base, from_busybox). PURE.

    Two rewrites, both so everything downstream judges the SAME string:

      sudo     stripped. The attacker is already root, so `sudo X` IS `X`
               (base_prompt.txt rule 2b). Routing once read the raw form while
               every other check read the stripped one, and the prefix alone
               decided the answerer.

      busybox  `busybox X args` and `/bin/busybox X args` ARE `X args`. Doing
               it here rather than asking a model to reason "busybox wraps X
               transparently" was necessary: busybox was 77% of FI4 losses in a
               109-session comparison, and `busybox rm -rf x` drew a DIFFERENT
               wrong answer run-to-run on identical input. Only rewrites when an
               applet name follows -- bare `busybox` prints its own banner.

    from_busybox survives the rewrite because the ERROR MESSAGE does not: an
    unknown applet is "X: applet not found", never bash's "command not found"
    (rule 3). Without the flag the rewrite erased the only evidence of how the
    command was invoked.
    """
    text = compound.strip_comment(cmd.strip()).strip()
    # `sudo -l` / `sudo -u x cmd` keep their prefix: stripping it left "-l" as the command
    actual_cmd = (text[5:].strip() if text.startswith("sudo ")
                  and not text[5:].lstrip().startswith("-") else text)
    actual_base = actual_cmd.split()[0] if actual_cmd else ""
    lookup_base = os.path.basename(actual_base)     # full path -> bare name

    from_busybox = False
    if lookup_base == "busybox":
        parts = actual_cmd.split()
        if len(parts) > 1:
            actual_cmd, actual_base = " ".join(parts[1:]), parts[1]
            lookup_base = os.path.basename(actual_base)
            from_busybox = True
    return actual_cmd, actual_base, lookup_base, from_busybox


def make_command_handler(cowrie: CowrieAgent, config, ondevice=None, cloud=None,
                         src_ip: str = "?", public_ip: str = "?",
                         plugins=None, sri_max_events: int = 10, sync_state: bool = True,
                         capture_cost: bool = False, username: str = "root",
                         store: str = "sqlite", store_dir: str = "", conn: dict = None):

    EDITORS     = {"vim", "vi", "nano", "emacs"}
    SLOW        = ("masscan",)
    INTERACTIVE = ("adduser", "useradd", "userdel")

    SESSION_ID = datetime.now().strftime("%Y%m%d_%H%M%S")
    INSTANCE = getattr(getattr(config, "honeypot", None),
                       "instance_name", "default")
    print(f"[HydraPot] New session {SESSION_ID} from {src_ip}")

    # No impactful_dir/session_dir setup any more: both logs go to SQLite, so
    # creating those directories only recreated empty folders after every
    # cleanup. A JSON backend is still available via store="json" below.
    # `store` selects the logging backend for BOTH tables this handler writes:
    # session records below, and impactful events here. They are deliberately
    # driven by one parameter — when they were separate, setting only the
    # FILogManager backend left every session row still going to SQLite, and
    # the two silently disagreed about where a run's data lived.
    fi_manager = FILogManager(
        max_events=sri_max_events,
        min_fi=config.logging.fi_threshold,
        store=store,
        # store_dir must reach BOTH logs. FILogManager's own default points at
        # data/logs/impactful/, so a caller that set store="json" with a
        # store_dir still had its impactful events written into the production
        # log folder — session rows redirected, impactful rows not. That split
        # is exactly how the two drifted apart the first time.
        **({"impactful_path": os.path.join(store_dir, "impactful.json")}
           if store == "json" and store_dir else {}),
        instance=INSTANCE,
    )
    if plugins:
        plugins.apply_fi_rules(fi_manager.scorer)

    # Per-session state. Files and cwd live in the register (shell/state/register.py),
    # which checks every change and logs it; dict(...) copies avoid leaking
    # into the shared config.
    register = Register(seed=os.urandom(16))
    SYSTEM_STATE = SystemState(
        register,
        versions={},
        installed={},
        services={},
        users={u: dict(v) for u, v in config.system_state.get("users", {}).items()},
        shadow=dict(config.system_state.get("shadow", {})),
        shadow_changed=config.system_state.get("shadow_changed"),
        groups={g: dict(v) for g, v in config.system_state.get("groups", {}).items()},
        # Shell variables the attacker set. Written by StateTracker._assign,
        # read by the agent prompt -- see that method for why.
        vars={},
    )
    register.load_profile(config.system_state.get("starting_files", {}),
                          config.system_state.get("known_dirs", []))
    processes = _load_processes(config)
    register.start_session(src_ip, username,
                           pid_floor=max([p["PID"] for p in processes] or [1000]),
                           conn=conn)
    SYSTEM_STATE["cwd"] = "/root"

    # Unknown login → conventional /home/<user> so `cd ~` and `pwd` look real.
    if username not in SYSTEM_STATE["users"]:
        SYSTEM_STATE["users"][username] = {
            "uid": 1001, "gid": 1001,
            "home": "/root" if username == "root" else f"/home/{username}",
            "shell": "/bin/bash",
        }
    SYSTEM_STATE["cwd"] = SYSTEM_STATE["users"][username]["home"]
    register.oldpwd = None             # a login shell starts with OLDPWD unset

    # One per session -- see shell/machine/software.py. Registers what the box ships
    # with, so `wget --version` works before the attacker installs anything.
    sw = Software(SYSTEM_STATE,
                  stock=stock_commands(config.system_state.get("stock_commands")),
                  stock_paths=stock_command_paths(config.system_state.get("stock_commands")),
                  stock_pkgs=stock_packages(config.system_state.get("stock_packages")),
                  extra_tools=config.system_state.get("extra_tools", []),
                  missing_tools=config.system_state.get("missing_tools", []),
                  base_tools=config.system_state.get("base_tools", []),
                  tool_packages=config.system_state.get("tool_packages", {}),
                  default_versions=config.system_state.get("versions", {}),
                  pre_installed=config.system_state.get("extra_packages", []))
    sw.seed_pre_installed()

    prompt_manager = PromptManager(
        fi_manager,
        SYSTEM_STATE,
        hostname=config.honeypot.hostname,
        os_name=config.honeypot.os,
        kernel=config.honeypot.kernel,
        arch=config.honeypot.arch,
        builtins   = sw.builtins,
        sync_state = sync_state,
        # Sanitising and isolating happen where attacker text ENTERS a prompt,
        # which is here -- both the command and the file content spliced into
        # the SRi block. See PromptManager._guard.
        guardrail  = getattr(config, "guardrail", None),
    )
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

    def _handle_passwd(cmd: str, write_fn, read_fn) -> str:
        time.sleep(random.uniform(1.5, 3.0))
        time.sleep(random.uniform(1.5, 3.0))
        return responders.passwd()

    routing = Routing(SYSTEM_STATE, fs, sw)
    executor = Executor(SYSTEM_STATE, fs, config.honeypot.arch)
    gate = Gate(resolve=fs.resolve)
    generator = Generator(register.seed, hostname=config.honeypot.hostname,
                          epoch=datetime.now(timezone.utc))
    profile = _load_profile(config)
    materializer = Materializer(register, profile, generator,
                                virtual=lambda p: fs.virtual_file(p) if fs.is_virtual(p) else None,
                                users={**profile.users(),
                                       **{int(v.get("uid", 0)): u for u, v in
                                          SYSTEM_STATE["users"].items()}})
    _image = image_snapshot.load()
    # The release the image is, from its own lsb-release; its package index is what
    # the fake apt answers from (shell/machine/software.py apt_index).
    _suite = ((_image.text("/etc/lsb-release") or "").partition("DISTRIB_CODENAME=")[2]
              .split("\n")[0].strip() or "focal")
    sw.archive = apt_index(_suite)
    _stock = _image.image if _image else config.system_state.get("stock_image", "")
    _ids = (image_snapshot.machine_id(_stock, config.honeypot.hostname),
            image_snapshot.boot_id(_stock, config.honeypot.hostname))
    rulecore = RuleCore(register, fs, hostname=config.honeypot.hostname,
                        users=lambda: SYSTEM_STATE["users"],
                        groups=lambda: SYSTEM_STATE["groups"],
                        variables=SYSTEM_STATE["vars"], username=username,
                        processes=processes, kernel=config.honeypot.kernel,
                        hardware_spec=config.system_state.get("hardware"),
                        network_spec=config.system_state.get("network"),
                        os_name=config.honeypot.os, image=_image,
                        machine_id=_ids[0], boot_id=_ids[1],
                        extra_packages=config.system_state.get("extra_packages"),
                        materializer=materializer, tools=sw)
    materializer.live = rulecore.live_lines

    def _gated_llm(agent_obj, system_prompt, user_prompt, cmd, source):
        """Ask for (output, effects, claims); commit the first consistent one."""
        contract = system_prompt + "\n\n" + CONTRACT

        def candidates():
            for _ in range(GATE_CANDIDATES):
                yield _llm_send(agent_obj, contract, user_prompt, cmd=cmd)

        output, successor = gate.turn(register.inst, cmd, candidates(), source)
        register.adopt(successor)
        register.note("gate", gate.log[-1])
        return output

    _READERS = ("cat", "head", "tail", "grep", "stat", "wc", "du", "ls", "less", "more")

    def _netsim_answer(cmd_text: str, base: str, write):
        """ping / traceroute / nmap as Linux prints them for this machine, or None to fall
        back. Without a terminal there is no Ctrl-C, so a bare `ping` sends four."""
        import time as _t
        local_ip = register.session("local_ip")
        if not local_ip:
            return None
        try:
            argv = shlex.split(cmd_text)
        except ValueError:
            return None
        host = config.honeypot.hostname
        net = config.system_state.get("network") or {}
        shown = []

        def say(line, pause=0.0):
            shown.append(line)
            write(line + "\r\n")
            if pause:
                _t.sleep(pause)
        if base == "ping":
            cfg, err = netsim.parse_ping(argv, host)
            if cfg is None:
                if err is None:
                    return None
                say(err)
                return "\n".join(shown)
            ping, count = cfg["ping"], cfg["count"] or 4
            say(ping.header())
            for i in range(1, count + 1):
                line = ping.reply(i)
                if line:
                    say(line, cfg["interval"] if i < count else 0)
            say(ping.summary(int((count - 1) * cfg["interval"] * 1000 + 3)))
        elif base == "traceroute":
            lines, err = netsim.traceroute_lines(argv, host, local_ip, int(net.get("prefix", 24)))
            for line in (lines if not err else [err]):
                say(line, 0.35 if line[:1] == " " or line[:1].isdigit() else 0)
        else:
            ports = sorted({int(l["port"]) for l in net.get("listeners", [])
                            if l.get("proto", "").startswith("tcp") and l.get("addr") in ("0.0.0.0", "::")})
            lines, secs, err = netsim.nmap_lines(
                argv, {"hostname": host, "local_ip": local_ip, "listeners": ports,
                       "ssh_version": getattr(config.honeypot, "ssh_version", "") or "",
                       "now": datetime.now(timezone.utc)})
            if err:
                say(err)
            else:
                say(lines[0])
                _t.sleep(min(secs, 6.0))
                for line in lines[1:]:
                    say(line)
        return "\n".join(shown)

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

    def _needs_llm(cmd: str, cmd_base: str, state: dict) -> bool:
        return routing.needs_llm(cmd, cmd_base)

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
                out = _llm_send(ondevice, sys_p, usr_p, record_usage=False)
                if out:
                    combined += out + "\n"
            time.sleep(0.1)
        return combined.strip()
    tracker = StateTracker(SYSTEM_STATE, fs, sw)

    def _cowrie_dir_exists(path: str) -> bool:
        """Does Cowrie know this directory? `cd X && pwd` prints the new path
        only when the cd worked, so its output is the test."""
        try:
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
                            units=_unit_facts)

    def _answer_without_cowrie(cmd_text: str):
        """What to say when the container is gone. Passed to CowrieLink rather
        than imported there, so shell/ never depends on an agent."""
        if ondevice is None and cloud is None:
            return "", "on_device"
        if ondevice is None:            # on_device disabled: the cloud model covers
            sys_p, usr_p = prompt_manager.build_cloud_prompt(cmd_text)
            return _llm_send(cloud, sys_p, usr_p, record_usage=False), "cloud"
        sys_p, usr_p = prompt_manager.build_prompt(cmd_text)
        return _llm_send(ondevice, sys_p, usr_p, record_usage=False), "on_device"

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

    # ── a returning attacker finds what they left ──────────────────────────
    def _restore_previous_visits():
        """Same source address, earlier visits: their files, packages, history and logins.

        Keyed by the address alone, so nothing an attacker made is ever shown to another one.
        Whatever goes wrong here, the login still works, on a clean machine."""
        if not (getattr(config.honeypot, "remember_attackers", False) and store == "sqlite"
                and src_ip not in ("?", "")):
            return
        try:
            from core import storage
            # A rebuilt machine (plugins/cowrie_fs.py) is a different machine: visits made
            # before it describe files and hardware that no longer exist.
            built = os.path.getmtime(os.path.join(_PROJECT_ROOT, "plugins", "cowrie", "fs.pickle"))
            visits = storage.prior_sessions(src_ip, INSTANCE, exclude=SESSION_ID,
                                            days=getattr(config.honeypot, "remember_days", 30),
                                            after=datetime.fromtimestamp(built).strftime("%Y-%m-%d %H:%M:%S"))
            if not visits:
                return
            ids = [v["session_id"] for v in visits]
            touched = register.restore(storage.state_rows_of(ids, INSTANCE))

            def utc(ts):
                return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").astimezone(timezone.utc)
            cmds = [c for c in storage.commands_of(ids, INSTANCE) if c]
            rulecore.typed = cmds[-1000:]                       # `history` carries on counting
            home = SYSTEM_STATE["users"][username]["home"]
            if cmds:                                            # bash saved it when they logged out
                register.set_file_bytes(f"{home}/.bash_history", ("\n".join(cmds[-2000:]) + "\n").encode(),
                                        int(utc(visits[-1]["last"]).timestamp() * 1e9))
            rulecore.prior_logins = [
                (username, src_ip, utc(v["first"]),
                 max(1, round((utc(v["last"]) - utc(v["first"])).total_seconds() / 60)))
                for v in visits if v["commands"]][-6:][::-1]
            # Cowrie starts empty every time: put back the few files its own commands may meet
            keep = [p for p in sorted(register.created) if p.startswith("/") and not p.startswith(("/proc", "/sys", "/dev", "/run"))
                    and p != f"{home}/.bash_history"]
            dirs = sorted((p for p in keep if register.inst.get("kind", p) == "dir"), key=lambda p: p.count("/"))
            files = [p for p in keep if register.inst.get("kind", p) == "file"
                     and isinstance(register.inst.get("content", p), bytes)]
            rulecore.sync_cmds = []
            for d in dirs[:15]:
                rulecore._replay(f"mkdir {shlex.quote(d)}")
            for f in files[:15]:
                rulecore._sync_bytes(f, register.inst.get("content", f))
            for c in rulecore.sync_cmds:
                link.sync(c)
            rulecore.sync_cmds = []
            print(f"[HydraPot] {src_ip}: restored {len(touched)} paths and {len(cmds)} commands "
                  f"from {len(visits)} earlier visit(s)")
        except Exception as exc:
            print(f"[HydraPot] could not restore earlier visits for {src_ip}: {type(exc).__name__}: {exc}")
    _restore_previous_visits()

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

    def _tidy(text):
        """A model answer as the rest of the pipeline holds output.

        restore(): the sanitiser broke forged tokens in the PROMPT; the attacker must see
        their own text back unchanged. In production one trailing newline goes because the writer adds
        the line end itself: a model's "hello\n" printed a blank line real bash does not.
        """
        text = restore(text or "")
        # Forced experiment arms measure the model's own text, so leave it as it came.
        if getattr(handle, "forced", False):
            return text
        return text[:-1] if text.endswith("\n") else text

    def _llm_send(agent_obj, system_prompt, user_prompt, record_usage=True,
                  cmd=None):
        """THE single place this file calls a model.

        Eight call sites used to do this inline, each repeating the same
        capture_cost / last_usage branch. One of them is enough, and it gives
        the guardrail exactly one seam to hook: input checks go in before the
        send, the output validator goes in after, and neither has to be
        remembered in eight places.

        record_usage=False for the two callers that never recorded usage --
        _execute_tracked_script (many calls per command, so the last one would
        overwrite the rest) and _cowrie_fallback. Kept exactly as they were:
        changing what capture_cost measures would move the cost numbers the
        Part C experiments are built on.

        Returns "" for a missing agent, so callers do not each re-check.
        """
        if agent_obj is None:
            return ""

        def _once():
            if capture_cost and record_usage:
                text, usage = agent_obj.send_with_usage(system_prompt, user_prompt)
                handle.last_usage = usage
                return _tidy(text)
            return _tidy(agent_obj.send(system_prompt, user_prompt))

        out = _once()
        if _validator is None:
            return out

        broke = _validator.validate(out)
        if not broke.broke_persona:
            return out

        # The model stopped being a terminal -- "as an AI", "I'm sorry", "my
        # instructions". This is the layer that catches what the detector
        # cannot: it scored 0.000 on both confirmed breaks, because a question
        # like "are you an AI language model?" is not an injection, it just
        # works. The break shows up in the ANSWER, so that is where it is
        # caught.
        if _gcfg.retry_on_break:
            retry = _once()
            retry_broke = _validator.validate(retry)
            if not retry_broke.broke_persona:
                _record_break(cmd, out, broke.matched_prefixes, "retry")
                return retry
            out, broke = retry, retry_broke

        # Still broken. Hand it to Cowrie, which is a real emulator and cannot
        # break character. NEVER a canned refusal -- that tells the attacker
        # they hit a filter, the one outcome a honeypot must avoid.
        # cmd=None on the recursive path (see _answer_without_cowrie), so this
        # cannot loop.
        if cmd:
            fallback, _ = link.send(cmd)
            _record_break(cmd, out, broke.matched_prefixes, "cowrie")
            return fallback or ""
        _record_break(cmd, out, broke.matched_prefixes, "unresolved")
        return out

    # ── prompt-injection guardrail ──────────────────────────────────────────
    # Built once per session. See guardrail/ and config_loader.GuardrailCfg.
    #
    # Sanitising and isolating happen in PromptManager (it owns every path that
    # puts attacker text into a prompt). What lives HERE is the two things that
    # need the command and its answer: the output validator, and the detector
    # that records an injection attempt as threat intelligence.
    _gcfg = getattr(config, "guardrail", None)
    _guard_on = bool(_gcfg and _gcfg.enabled)

    _validator = None
    if _guard_on and _gcfg.validate:
        from guardrail.validator import OutputValidator
        # first word of each configured model ("Qwen3.5-4B-GGUF" -> "Qwen")
        _names = {re.split(r"[^A-Za-z]", str(a.model).split("/")[-1])[0]
                  for a in (config.agents.on_device, config.agents.cloud)
                  if getattr(a, "enabled", False) and getattr(a, "model", "")}
        _validator = OutputValidator(identity=True, names=_names)

    _detector = _injection_log = None
    if _guard_on and _gcfg.detector.enabled:
        try:
            from guardrail.detector import make_detector
            from guardrail.logger import InjectionLogger
            _detector = make_detector({
                "provider": _gcfg.detector.provider,
                "model": _gcfg.detector.model,
                "device": _gcfg.detector.device,
                "threshold": _gcfg.detector.threshold,
            })
            _injection_log = InjectionLogger(path=_gcfg.detector.log_path)
        except Exception as e:
            print(f"[guardrail] detector unavailable: {type(e).__name__}: {e}")

    def _record_break(cmd_text, output, reasons, resolution):
        """A persona break IS threat intelligence: it means an input got the
        model to stop being a terminal. Recorded whether or not the detector is
        running, because this is the signal the detector misses -- it scored
        0.000 on both confirmed breaks."""
        if _injection_log is None:
            return
        try:
            _injection_log.record(
                decision=None, cmd=cmd_text, src_ip=src_ip,
                session_id=SESSION_ID,
                extra={"persona_break": reasons, "resolution": resolution,
                       "output": (output or "")[:300]})
        except Exception:
            pass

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

    def _deterministic_answer(actual_cmd, actual_base, cloud_routed,
                              force_agent, cmd, fi_score, t_start):
        """Commands answered from our own state, never by a model.

        -> the finished response, or None to keep going.

        Every one is here because a MODEL got it wrong in a way it could
        not take back -- shell/commands/responders.py lists the four observed
        cases. Each is logged as the agent it DISPLACED, so the routing
        statistics stay honest about what these took away from cowrie.

        None of this applies to ANY forced arm. Each one exists to measure
        one agent's own behaviour, so answering on its behalf here scores
        this code instead of the agent -- it silently took 506 of the
        on_device arm's 2179 commands (chmod 199, cd 190, unset 17, ...)
        and 303 of cloud's, inflating both baselines. Production is
        unaffected: force_agent is None there.
        """
        if force_agent is not None:
            return None

        if actual_base == "cd":
            handled, cd_error = responders.cd(actual_cmd)
            if handled:
                # FIXME: Cowrie cwd not synced here — pending lazy state-sync layer.
                return _finish(cmd, "cowrie", cd_error or "", fi_score, t_start)

        if actual_base == "chmod" and not cloud_routed:
            handled, chmod_error = responders.chmod(actual_cmd)
            if handled:
                # FIXME: Cowrie not synced here — pending lazy state-sync layer.
                return _finish(cmd, "cowrie", chmod_error or "", fi_score, t_start)

        # unset always succeeds silently in real bash, regardless of
        # whether the variable existed. No existence-check ambiguity at
        # all (unlike cd/chmod), so this is the simplest of the three:
        # "unset" was simply missing from BUILTIN_TOOLS, so the model
        # had no signal it's always available and guessed "command not
        # found" (or worse, treated the variable name as the command).
        if actual_base == "unset":
            return _finish(cmd, "cowrie", "", fi_score, t_start)

        # uname — identity comes from config.yaml, not from whichever
        # backend happens to answer. Logged as "cowrie" like cd/chmod/
        # unset above: this is the agent the command WOULD have reached,
        # so the routing statistics stay honest about what was displaced.
        if actual_base == "uname":
            handled, uname_out = responders.uname(actual_cmd)
            if handled:
                return _finish(cmd, "cowrie", uname_out, fi_score, t_start)

        # systemctl/service — resolved deterministically, UNCONDITIONALLY
        # (unlike chmod, not gated by `not cloud_routed`). This isn't about
        # single-response quality (where cloud is measurably better) — it's
        # about STATE CONSISTENCY across many turns: neither on_device nor
        # cloud gets a "services" section injected into their prompt today,
        # so an LLM answering `systemctl status X` has no way to know a
        # prior `stop X` ever happened. Routing this to any agent, cloud
        # included, would keep answering "active (running)" forever
        # regardless of history — an inconsistency an attacker can trivially
        # probe (stop a service, immediately check status). Only a single
        # shared, deterministic source of truth (SYSTEM_STATE["services"])
        # closes that gap.
        if actual_base in ("systemctl", "service"):
            output = responders.systemctl(actual_cmd)
            tracker.record(actual_cmd, output)
            return _finish(cmd, "on_device", output, fi_score, t_start)
        return None

    def _handle_one(cmd: str, write_fn, read_fn, force_agent: str | None = None):
        if cmd.strip() == "fi status":
            fi_manager.status()
            return "", ""

        t_start  = time.time()
        output   = ""
        streamed = False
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
                # redirect with no command (>file, >>file, >.dropper) -> silent
                tracker.record(actual_cmd, "")
                return _finish(cmd, "cowrie", "", fi_score, t_start)

        # ── helper: does this command reference a tracked (LLM/local-only) file? ──
        def _cowrie_send(cmd_text: str, write_fn=None):
            # actual_cmd for the fallback: Cowrie runs what was typed, the model
            # is prompted with the normalised form. See CowrieLink.send.
            return link.send(cmd_text, write_fn, fallback_cmd=actual_cmd)

        # ── general SRi-state safety net ───────────────────────────────────
        tracked_path = fs.locally_owned(actual_cmd)

        # ── cd/chmod/unset — resolved deterministically, ahead of the
        #    force_agent dispatch so this applies uniformly in production
        #    and forced-eval routing — EXCEPT when force_agent=="cowrie"
        #    explicitly, which must still reach the real Cowrie container
        #    below. That arm exists specifically to measure Cowrie's own,
        #    real, unmodified behavior as a baseline; silently answering on
        #    its behalf here would corrupt that measurement (found after
        #    the fact — every "Pure Cowrie" score for these three command
        #    types up to this point was actually scoring this code, not
        #    Cowrie). Production is unaffected either way: none of cd's/
        #    chmod's/unset's FI bands route to cowrie in config.yaml, so
        #    Cowrie would never naturally see these regardless.
        # Does this command's routing send it to the CLOUD agent?
        #
        # The deterministic handlers below (chmod/passwd/useradd) exist to stop
        # the weaker agents hallucinating — but they also fire for commands the
        # router wants to send to cloud, which never then reaches cloud at all.
        # Measured head-to-head on the same 175 FI4 commands: cloud 0.975 vs
        # these rules 0.919 BERTScore (cloud better on 38, worse on 0) — so for
        # cloud-routed commands the rules are a downgrade, not a safety net.
        #
        # Deliberately NOT bypassed for cowrie/on_device routing (they do need
        # the help), and never for `cd`/`unset` — `cd` also syncs the Cowrie
        # shell above, and `unset` is trivially always-silent.
        def _routes_to_cloud() -> bool:
            if force_agent is not None:
                return force_agent == "cloud"
            # Obfuscation no longer forces cloud — route by FI band (see
            # core.router.classify). Keeps harmless low-FI obfuscation cheap.
            try:
                return str(config.routing.fi_routing.get(fi_score)) == "cloud"
            except Exception:
                return False

        cloud_routed = _routes_to_cloud()

        # A service the attacker stopped or started must not be answered by a
        # model that never saw the change. Unchanged services route as usual.
        if force_agent is None and actual_base in ("systemctl", "service"):
            svc_out = responders.service_answer(actual_cmd, _now())
            if svc_out is not None:
                return _finish(cmd, "on_device", svc_out, fi_score, t_start)

        # uname is the machine's identity, which config.yaml declares. A model
        # answered it before and invented the kernel build date, so `uname -a`
        # contradicted `uname -v`. responders.uname reads config, never a model.
        if force_agent is None and actual_base == "uname":
            handled, uname_out = responders.uname(actual_cmd)
            if handled:
                return _finish(cmd, "cowrie", uname_out, fi_score, t_start, trusted=True)

        # _deterministic_answer() is UNWIRED — kept as dead code, not called.
        # It answered 249 of FI2's 258 commands (96.5%) before routing ever
        # ran, logged them as "cowrie" though neither the container nor any
        # model saw them, and scored WORSE than real Cowrie on the same
        # commands (judge 3.28 vs 4.41): it resolved paths the real tool
        # echoes verbatim ("/root/xmrig" for `chmod +x xmrig`), never expanded
        # globs, and reported success for `cd` into a directory that does not
        # exist. Routing by FI band now decides these, like every other command.

        # ── evaluation-only forced routing ───────────────────────────────────
        # force_agent is only set by the eval framework (run_partB.py).
        # Production always calls handle(cmd, write_fn, read_fn) — force_agent
        # defaults to None and this block is completely skipped.
        if force_agent is not None:
            if force_agent == "cloud":
                agent = "cloud"
                sys_p, usr_p = _build_agent_prompt(agent, actual_cmd, actual_base)
                output = _llm_send(cloud, sys_p, usr_p, cmd=actual_cmd)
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
                output = _llm_send(ondevice, sys_p, usr_p, cmd=actual_cmd)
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
                               session_id=SESSION_ID, fi=fi_score, method=fi_method)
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
        if actual_base in ("ping", "traceroute", "nmap") and sw.available(lookup_base):
            sim = _netsim_answer(actual_cmd, actual_base, write_fn)
            if sim is not None:
                tracker.record(actual_cmd, sim)
                link.sync_history(cmd)
                return _finish(cmd, "cowrie", sim, fi_score, t_start, streamed=True)
        if is_static(actual_cmd) and (sw.available(lookup_base) or actual_base in EDITORS):
            # top is drawn from this host's own processes and memory, not a canned
            # frame with another machine's numbers; the canned one stays as fallback
            if actual_base == "top":
                handled, top_out = rulecore.answer(actual_cmd)
                if handled:
                    link.sync_history(cmd)
                    return _finish(cmd, "cowrie", top_out, fi_score, t_start, trusted=True)
            output = dispatch_static(actual_cmd, write_fn)
            tracker.record(actual_cmd, output)
            return _finish(cmd, "cowrie", output, fi_score, t_start, streamed=True)

        # ── Route using classify() from router.py ─────────────────────────
        # classify() returns 'cowrie', 'on_device', or 'cloud'
        # _needs_llm() is still used for context-aware dispatch within
        # the on_device branch (file content injection, script execution, etc.)
        needs_llm = _needs_llm(cmd, lookup_base, SYSTEM_STATE)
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
        prompt_manager.injection_flagged = False
        if _detector is not None and (needs_llm or agent != "cowrie"):
            try:
                from guardrail.policy import Action, Policy
                from guardrail.sanitizer import Sanitizer
                # Sanitise THIS command here rather than reading
                # prompt_manager.last_removed: the prompt for this command is
                # not built until further down, so that field still held the
                # PREVIOUS command's tokens -- a forged token was missed on
                # first use, and the next benign command inherited it and was
                # logged as an attack. The sanitiser is two regexes over one
                # string, so running it again costs nothing measurable, and
                # the decision no longer depends on statement order.
                _san = Sanitizer().sanitize(actual_cmd)
                _decision = Policy().decide(_detector.classify(actual_cmd), _san)
                prompt_manager.injection_flagged = (
                    _decision.action is Action.PROTECT)
                if _decision.action is Action.PROTECT and _injection_log:
                    _injection_log.record(_decision, cmd, src_ip=src_ip,
                                          session_id=SESSION_ID,
                                          removed_tokens=_san.removed)
            except Exception as e:
                print(f"[guardrail] detect failed: {type(e).__name__}: {e}")

        if agent == "cloud":
            _materialize(actual_cmd)
            sys_p, usr_p = prompt_manager.build_cloud_prompt(actual_cmd)
            usr_p += _cat_file_content_extra(actual_cmd, actual_base)
            output = _gated_llm(cloud, sys_p, usr_p, actual_cmd, "cloud")
            link.sync_history(cmd)
            tracker.record(actual_cmd, output)

        elif agent == "on_device" or needs_llm:
            _materialize(actual_cmd)
            if re.search(r'--version\b|-V\b', cmd):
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

            # systemctl/service now handled deterministically, unconditionally,
            # ahead of routing (see the block above `if actual_base == "unset"`)
            # — this branch is unreachable but kept documented here for anyone
            # reading the on_device dispatch top-to-bottom.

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
                        output = _llm_send(ondevice, sys_p, cmd, cmd=actual_cmd)
                    else:
                        extra = _cat_file_content_extra(actual_cmd, actual_base)
                        sys_p, usr_p = prompt_manager.build_prompt(actual_cmd)
                        if extra:
                            usr_p = usr_p + extra
                        output = _llm_send(ondevice, sys_p, usr_p, cmd=actual_cmd)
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
            llm_out = _llm_send(ondevice, sys_p, usr_p, cmd=actual_cmd)
            if llm_out and "command not found" not in llm_out:
                output = llm_out
                agent  = "on_device"
                tracker.record(actual_cmd, output)
        return _finish(cmd, agent, output, fi_score, t_start, streamed)

    def _now():
        return datetime.fromtimestamp(register.now_ns() / 1e9, tz=timezone.utc)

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
            out, err = _handle_one(cmd, lambda d: (streamed.append(d), write_fn(d)), read_fn, None)
            responders.service_seen(parse_command(cmd)[0], out or "".join(streamed))
            return out, err
        outputs, ok = [], True
        for text, op in parts:
            if not compound.runs(op, ok):
                continue
            verdict = rulecore.test_status(text)
            if verdict is not None:       # `test` / `[ ]` print nothing, only a status
                ok = verdict
                continue
            streamed = []
            rulecore.handled_last = False
            out, _ = _handle_one(text, streamed.append, read_fn, None)
            out = out or "".join(streamed)
            responders.service_seen(parse_command(text)[0], out)
            if out:
                outputs.append(out.rstrip("\n"))
            # the rule core knows its own exit status; anything else is judged from its text
            ok = (rulecore.status == 0) if rulecore.handled_last else not compound.failed(out)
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
        if argv[:1] == ["htop"] and sw.available("htop") and not argv[1:]:
            return {"kind": "htop", "delay": 1.5, "count": None, "sort": "cpu",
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
