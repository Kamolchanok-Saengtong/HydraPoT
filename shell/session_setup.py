"""
shell/session_setup.py -- building the objects one SSH session is made of.

shell/session.py make_command_handler() calls these in order, then wires the
results together and dispatches commands. Kept apart so the dispatch code reads
as dispatch: nothing here decides how a command is answered.
"""
import json
import os
from datetime import datetime, timezone

from core import snapshot as image_snapshot
from prompt.fi_manager import FILogManager
from prompt.prompt_manager import PromptManager, _decode_echo_payload, _looks_binary
from shell.commands import compound
from shell.commands.rulecore import RuleCore
from shell.machine.software import Software, apt_index, stock_command_paths, stock_commands, stock_packages
from shell.state.procfs import Generator
from shell.state.profile import Materializer, Profile
from shell.state.register import Register, SystemState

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


def build_fi_manager(config, sri_max_events, store, store_dir, INSTANCE):
    # No impactful_dir/session_dir setup any more: both logs go to SQLite, so
    # creating those directories only recreated empty folders after every
    # cleanup. A JSON backend is still available via store="json" below.
    # `store` selects the logging backend for BOTH tables this handler writes:
    # session records below, and impactful events here. They are deliberately
    # driven by one parameter — when they were separate, setting only the
    # FILogManager backend left every session row still going to SQLite, and
    # the two silently disagreed about where a run's data lived.
    return FILogManager(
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


def build_state(config, username, src_ip, conn):
    """The register and SYSTEM_STATE for one login, and the process table it starts with."""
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
    return register, SYSTEM_STATE, processes


def build_software(config, SYSTEM_STATE):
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
    return sw


def build_prompt_manager(config, fi_manager, SYSTEM_STATE, sw, sync_state):
    return PromptManager(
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


def build_rulecore(config, register, SYSTEM_STATE, fs, sw, processes, username):
    """The rule core, the procfs generator, profile and materializer it reads from, and the
    release codename (e.g. focal) the image is, which apt's answers name."""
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
    return generator, profile, materializer, rulecore, _suite
