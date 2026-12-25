"""Building the config dict, and reading and writing config.yaml."""

import os
import yaml

from .os_choice import default_os, kernel_for
from .ui import _print


def _default_routing_mode() -> str:
    """smart_router needs torch and friends (the [router] extra). Defaulting a base
    install to it made `hp --run` refuse to start until the user found that out."""
    import importlib.util
    have = all(importlib.util.find_spec(m) for m in ("torch", "sentence_transformers", "gymnasium"))
    return "smart_router" if have else "user_control"


# Anchored to this file's own location (repo root), not the process's current
# working directory — otherwise running `hp --init` from any other directory
# silently finds no config.yaml and falls back to generic wizard defaults
# instead of your real, already-configured values.
# config.yaml lives at the project root, two levels up from cli/wizard/
CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "config.yaml")


# ─── Default system_state template ────────────────────────────────────────────
# Used ONLY for a brand-new config (no existing config.yaml). On any re-run the
# wizard PRESERVES whatever system_state is already in config.yaml — including
# base_tools — so `hp --init` never wipes hand-edited tools. This is the single
# source of truth for "what tools exist on the fake machine".
DEFAULT_SYSTEM_STATE = {
    "base_tools": [
        "ls, cat, cp, mv, rm, mkdir, rmdir, touch, echo, pwd, head, tail, sort, uniq",
        "wc, cut, tr, tee, dd, df, du, chmod, chown, chgrp, ln, basename, dirname",
        "readlink, stat, truncate, nproc, id, whoami, who, users, groups, env, printenv",
        "date, sleep, seq, yes, test, expr, base64, md5sum, sha1sum, sha256sum, sha512sum",
        "cksum, comm, fold, nl, od, paste, split, tac, mktemp, realpath, timeout, install",
        "mkfifo, nice, nohup, printf, tty, uname, vdir, dir, arch, logname, shred, sync",
        "mount, umount, fdisk, lsblk, blkid, dmesg, more, kill, mountpoint, hexdump",
        "getopt, flock, renice, taskset, lscpu, lsmem, findmnt, rev, column, whereis",
        "cal, last, su, login, fsck, mkswap, swapon, swapoff, uuidgen, namei, ionice",
        "ps, top, free, pkill, pgrep, pmap, pwdx, sysctl, tload, uptime, vmstat, w, watch",
        "ifconfig, netstat, route, arp, ip, ss, bridge, tc, nstat, ping, arping, tracepath",
        "grep, egrep, fgrep, sed, awk, gawk, tar, gzip, gunzip, zcat, bzip2, bunzip2",
        "xz, unxz, find, xargs, diff, cmp, file, less, nano, vi, hostname, which, logger",
        "passwd, useradd, userdel, usermod, groupadd, gpasswd, chage, crontab, adduser",
        "apt, apt-get, apt-cache, dpkg, dpkg-query, update-alternatives",
        "systemctl, journalctl, loginctl, timedatectl, hostnamectl, sudo, sudoedit, service",
        "bash, sh, ssh, scp, sftp, ssh-keygen, perl, python3, gpg, curl, wget, openssl",
        "dig, nslookup, host, traceroute, umask, xxd, at, finger, ltrace, strace",
    ],
    "starting_files": {
        "/etc/passwd": {"perms": "-rw-r--r--", "size": "2.1K"},
        "/etc/shadow": {"perms": "-rw-r-----", "size": "1.4K"},
        "/var/log":    {"perms": "drwxr-xr-x", "size": "4.0K"},
    },
}


def build_default_config(existing: dict) -> dict:
    """Build a config dict from defaults (or last saved config if it exists)."""
    hp = existing.get("honeypot", {})
    cw = existing.get("agents", {}).get("cowrie", {})
    od = existing.get("agents", {}).get("on_device", {})
    cl = existing.get("agents", {}).get("cloud", {})

    return build_config(
        honeypot   = {
            "hostname":      hp.get("hostname", "svr04"),
            "instance_name": hp.get("instance_name", "default"),
            "os":            default_os(hp),
            "port":          hp.get("port",     2223),
            **kernel_for(default_os(hp), hp),
        },
        deployment = {"host": hp.get("host", "127.0.0.1")},
        cowrie     = {
            "enabled":  cw.get("enabled",  True),
            "host":     cw.get("host",     "127.0.0.1"),
            "port":     cw.get("port",     2222),
            "username": cw.get("username", "root"),
            "password": cw.get("password", "root"),
        },
        on_device  = {
            "enabled":      od.get("enabled",      True),
            "model":        od.get("model",        "Qwen/Qwen2.5-1.5B-Instruct"),
            "quantization": od.get("quantization", "4bit"),
            "gguf_file":    od.get("gguf_file",    ""),
            "temperature":  od.get("temperature",  0.7),
            "max_tokens":   od.get("max_tokens",   256),
            "do_sample":    od.get("do_sample",    True),
        },
        cloud      = _cloud_dict_with_base_url(cl),
        # PRESERVE existing system_state/logging/routing.fallback/
        # static_commands/fi_routing across re-runs — none of these should
        # ever get silently reset
        existing_system_state    = existing.get("system_state"),
        existing_logging          = existing.get("logging"),
        existing_fallback         = existing.get("routing", {}).get("fallback"),
        existing_static_commands  = existing.get("static_commands"),
        existing_fi_routing       = existing.get("routing", {}).get("fi_routing"),
        existing_mode             = existing.get("routing", {}).get("mode"),
    )


def _cloud_dict_with_base_url(cl: dict) -> dict:
    """Build the cloud agent dict, preserving base_url if it was already set
    — base_url has no interactive prompt of its own (only review_and_edit's
    per-field editor sets it), so it must be carried through here or `hp --init`
    silently drops it back to agents.py's hardcoded fallback URL."""
    d = {
        "enabled":     cl.get("enabled",     False),
        "provider":    cl.get("provider",    "openai"),
        "model":       cl.get("model",       "gpt-4o-mini"),
        "temperature": cl.get("temperature", 0.3),
        "max_tokens":  cl.get("max_tokens",  512),
        # kept through `hp --init`; the attacker-driven bill is capped by default
        "daily_call_limit":   cl.get("daily_call_limit",   1000),
        "session_call_limit": cl.get("session_call_limit", 60),
    }
    if "base_url" in cl:
        d["base_url"] = cl["base_url"]
    return d


def load_existing() -> dict:
    """Load current config.yaml if it exists, for pre-filling defaults."""
    if not os.path.exists(CONFIG_PATH):
        return {}
    try:
        with open(CONFIG_PATH) as f:
            return yaml.safe_load(f) or {}
    except Exception:
        return {}


DEFAULT_LOGGING = {
    "session_dir":   "data/logs/sessions",
    "impactful_dir": "data/logs/impactful",
    "auth_log":      "data/logs/auth_log.json",
    "fi_threshold":  2,
}


DEFAULT_STATIC_COMMANDS = [
    "nmap", "ping", "traceroute", "tracepath",
    "top", "htop", "watch", "tail",
    "vim", "vi", "nano", "emacs",
    "less", "more",
]


# capability rank, weakest to strongest — same ranking router.py uses at
# runtime for its own fallback logic. Kept in sync intentionally: both are
# "cowrie is the simplest agent, cloud is the most capable" statements.
_AGENT_RANK = {"cowrie": 0, "on_device": 1, "cloud": 2}


def _default_fi_routing(cowrie_enabled: bool, on_device_enabled: bool, cloud_enabled: bool) -> dict:
    """
    Today's designed default (see project notes), generalized by how many
    agents are actually enabled — always just a STARTING template; classify()
    in router.py reads whatever ends up in config.yaml, hand-edited or not.
      1 agent enabled  -> every FI band routes to that one agent
      2 agents enabled -> bottom 2 bands (0-1) to the weaker agent,
                          top 3 bands (2-4) to the stronger one
      3 agents enabled -> 0-1 cowrie, 2-4 on_device (cloud stays purely
                          obfuscation-triggered, no FI band maps to it here)
    """
    enabled = [a for a, on in (("cowrie", cowrie_enabled),
                                ("on_device", on_device_enabled),
                                ("cloud", cloud_enabled)) if on]
    if not enabled:
        enabled = ["cowrie"]   # never leave routing with nowhere to go

    if len(enabled) == 1:
        agent = enabled[0]
        return {i: agent for i in range(5)}

    if len(enabled) == 2:
        weak, strong = sorted(enabled, key=lambda a: _AGENT_RANK[a])
        return {0: weak, 1: weak, 2: strong, 3: strong, 4: strong}

    return {0: "cowrie", 1: "cowrie", 2: "on_device", 3: "on_device", 4: "on_device"}


def build_config(honeypot: dict, deployment: dict, cowrie: dict,
                 on_device: dict, cloud: dict,
                 existing_system_state: dict | None = None,
                 existing_logging: dict | None = None,
                 existing_fallback: str | None = None,
                 existing_static_commands: list | None = None,
                 existing_fi_routing: dict | None = None,
                 existing_mode: str | None = None) -> dict:
    """
    Assemble all answers into a single config dict for YAML output.

    system_state (base_tools / starting_files), logging, routing.fallback,
    static_commands, AND routing.fi_routing are all PRESERVED from the
    existing config when present — the wizard never regenerates or wipes
    hand-edited values. Only a brand-new config (nothing existing yet), or
    an fi_routing table that references an agent you just disabled, gets a
    freshly generated default (see _default_fi_routing) — with a printed
    note explaining why, since that changes HydraPoT's behavior.
    """
    enabled_now = {a for a, c in (("cowrie", cowrie), ("on_device", on_device), ("cloud", cloud))
                   if c["enabled"]}

    existing_fi_agents = set(existing_fi_routing.values()) if existing_fi_routing else set()
    if existing_fi_routing and existing_fi_agents.issubset(enabled_now):
        fi_routing = existing_fi_routing
    else:
        fi_routing = _default_fi_routing(cowrie["enabled"], on_device["enabled"], cloud["enabled"])
        if existing_fi_routing:
            _print(
                "\n  ℹ️  Routing table regenerated for your current agent selection "
                f"({', '.join(sorted(enabled_now)) or 'none'}) — the previous FI-band "
                "mapping referenced an agent you just disabled. You can hand-edit "
                "config.yaml's routing.fi_routing afterward to anything you want — "
                "just know that different agent combinations change HydraPoT's "
                "behavior and performance characteristics.",
                style="yellow",
            )

    return {
        "honeypot": {
            "hostname":      honeypot["hostname"],
            "instance_name": honeypot.get("instance_name", "default"),
            "os":            honeypot["os"],
            # Must stay consistent with "os" — see OS_KERNELS.
            "kernel":        honeypot["kernel"],
            "kernel_build":  honeypot["kernel_build"],
            "arch":          honeypot["arch"],
            "host":          deployment["host"],
            "port":          honeypot["port"],
        },
        "agents": {
            "cowrie":    cowrie,
            "on_device": on_device,
            "cloud":     cloud,
        },
        "routing": {
            # a new install routes with the trained Honey Router when its [router] extra is
            # installed, else with the FI table; an existing choice is kept
            "mode": existing_mode or _default_routing_mode(),
            "fallback": existing_fallback or "cowrie",
            "fi_routing": fi_routing,
        },
        "static_commands": existing_static_commands or DEFAULT_STATIC_COMMANDS,
        "logging": existing_logging or DEFAULT_LOGGING,
        # PRESERVE existing system_state; only fall back to the default template
        # for a brand-new config. Never overwrite hand-edited base_tools.
        "system_state": existing_system_state or DEFAULT_SYSTEM_STATE,
    }


def _merge_into_existing(existing: dict, new: dict) -> dict:
    """The wizard's answers on top of what config.yaml already holds.

    The wizard asks about six sections. config.yaml has more (dashboard, filesystem and
    its decoy files, aggregation, power_tariff, ssh_version, routing.mode ...), and
    writing only the six used to drop the rest on every re-run. The two agent blocks are
    replaced whole, so a setting the wizard no longer sets (such as mode: ollama after
    switching to a local model) does not linger.
    """
    out = dict(existing)
    for key, value in new.items():
        if isinstance(value, dict) and isinstance(existing.get(key), dict) and key != "agents":
            out[key] = {**existing[key], **value}
        elif key == "agents" and isinstance(existing.get(key), dict):
            out[key] = {**existing[key], **value}
        else:
            out[key] = value
    return out


def _update_in_place(node, new: dict) -> None:
    """Change only what differs, so untouched lines keep their comments and layout."""
    for key in [k for k in node if k not in new]:
        del node[key]
    for key, value in new.items():
        if isinstance(value, dict) and isinstance(node.get(key), dict):
            _update_in_place(node[key], value)
        elif key not in node or node[key] != value:
            node[key] = value


def save_config(config_dict: dict):
    """Write config dict to config.yaml, keeping the existing file's comments."""
    try:
        with open(CONFIG_PATH) as fh:
            config_dict = _merge_into_existing(yaml.safe_load(fh) or {}, config_dict)
        from ruamel.yaml import YAML
        rt = YAML()
        rt.preserve_quotes = True
        rt.width = 4096           # never re-wrap a long line the operator wrote
        rt.representer.add_representer(
            type(None), lambda r, _: r.represent_scalar("tag:yaml.org,2002:null", "null"))
        with open(CONFIG_PATH) as fh:
            doc = rt.load(fh)
        _update_in_place(doc, config_dict)
        with open(CONFIG_PATH, "w") as fh:
            rt.dump(doc, fh)
        return
    except (OSError, yaml.YAMLError):
        pass                      # first run, or an unreadable file: write what we have
    with open(CONFIG_PATH, "w") as f:
        f.write("# ═══════════════════════════════════════════════════════════════════════════════\n")
        f.write("# HydraPoT Configuration\n")
        f.write("# ═══════════════════════════════════════════════════════════════════════════════\n")
        f.write("# Generated by `hp --init`. Edit directly or re-run `hp --init` to reconfigure.\n\n")
        yaml.dump(config_dict, f, default_flow_style=False, sort_keys=False, allow_unicode=True)
