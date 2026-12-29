"""
shell/commands/rules/environment.py -- Shell variables: export, env, printenv.

A mixin of RuleCore (shell/commands/rulecore.py): `self` is the RuleCore, so
every helper and the session state it holds are available here.
"""
import random
import re

from shell.state.world import Fact
from shell.commands.rules.common import _SSH_PORT

# A variable set to $(cmd): we know which command fills it, not what it printed.
UNKNOWN = object()


class EnvironmentRules:

    # ── variables ──────────────────────────────────────────────────────────

    def _cmd_export(self, argv):
        pairs = [a for a in argv[1:] if not a.startswith("-")]
        if not pairs or not all(re.fullmatch(r"\w+=.*", a, re.S) for a in pairs):
            return False, None
        for pair in pairs:
            name, value = pair.split("=", 1)
            cur = self.inst.get("env", name)
            remove = {Fact("env", name, cur)} if cur is not None else set()
            self.reg.commit({Fact("env", name, value)}, remove, why=f"export {name}")
            self.variables[name] = value
        self.changed = True
        return True, ""

    def _login_env(self, tool: str = "env"):
        """The environment sshd and pam_systemd hand a login shell on Ubuntu 20.04, or
        None when the SSH layer did not tell us the connection (then Cowrie answers)."""
        reg = self.reg
        ip, port, local = reg.session("ip"), reg.session("port"), reg.session("local_ip")
        if ip is None or local is None:
            return None
        user = self.users().get(self.username) or {}
        uid, term = user.get("uid", 0), reg.session("term")
        runtime = f"/run/user/{uid}"
        env = [("SHELL", user.get("shell", "/bin/bash")), ("PWD", reg.cwd()),
               ("LOGNAME", self.username)]
        if term:
            env += [("XDG_SESSION_TYPE", "tty"), ("MOTD_SHOWN", "pam")]
        env += [("HOME", user.get("home", "/root")), ("LANG", "en_US.UTF-8"),
                ("SSH_CONNECTION", f"{ip} {port} {local} {_SSH_PORT}"),
                ("XDG_SESSION_CLASS", "user")]
        if term:
            env.append(("TERM", term))
        env += [("USER", self.username), ("SHLVL", "1"),
                ("XDG_SESSION_ID", str(reg.session("logind_session"))),
                ("XDG_RUNTIME_DIR", runtime), ("SSH_CLIENT", f"{ip} {port} {_SSH_PORT}"),
                ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"),
                ("DBUS_SESSION_BUS_ADDRESS", f"unix:path={runtime}/bus")]
        if term:
            env.append(("SSH_TTY", f"/dev/{reg.session('tty', 'pts/0')}"))
        exported = {k: self.inst.get("env", k) for k in self.inst.keys("env")}
        env = [(k, exported.pop(k, v)) for k, v in env] + sorted(exported.items())
        return env + [("_", f"/usr/bin/{tool}")]

    def _cmd_env(self, argv):
        return self._print_environ(argv, "env")

    def _print_environ(self, argv, tool):
        if len(argv) != 1:
            return False, None
        env = self._login_env(tool)
        if env is None:
            return False, None
        return True, "\n".join(f"{k}={v}" for k, v in env)

    def _value(self, name, exported=False):
        """The variable's text, None if unset, UNKNOWN if set to $(cmd).

        exported=True is printenv's view: a bare NAME=value is a shell variable,
        not in the environment, so only `export` and the login environment count."""
        if self.inst.get("env", name) is not None:
            return self.inst.get("env", name)
        if name in self.variables and not (exported and isinstance(self.variables[name], dict)):
            rec = self.variables[name]
            # `export` stores the text; StateTracker stores a bare NAME=value as
            # {"value": ...}, or {"from_command": ...} for NAME=$(cmd).
            if isinstance(rec, dict):
                return rec["value"] if "value" in rec else UNKNOWN
            return rec
        login = self._login_env()
        if login is not None and name != "_":
            found = dict(login).get(name)
            if found is not None:
                return found
        home = (self.users().get(self.username) or {}).get("home", "/root")
        return {"HOME": home, "USER": self.username, "LOGNAME": self.username,
                "PWD": self.reg.cwd(), "SHELL": "/bin/bash",
                "HOSTNAME": self.hostname}.get(name)

    def _cmd_printenv(self, argv):
        if len(argv) == 1:
            return self._print_environ(argv, "printenv")
        if len(argv) != 2:
            return False, None
        value = self._value(argv[1], exported=True)
        if value is None and argv[1] in self.variables:
            self.status = 1                 # a shell variable, set but not exported
            return True, ""
        if value is None:
            # An unset variable prints nothing; only claim it when we set others
            return (True, "") if self.inst.keys("env") else (False, None)
        return True, value

    def expansion(self, name):
        """What bash would put in place of $name, for a command Cowrie runs.

        ("value", text), ("command", cmd) for NAME=$(cmd), which Cowrie runs itself,
        or None to leave $name as typed (a bash variable we cannot give a value).
        "~user" asks for that account's home: None for no such account, which bash
        also leaves as typed.
        """
        if name.startswith("~"):
            user = self.users().get(name[1:])
            return ("value", user.get("home") or "/") if user else None
        special = self._special(name)
        if special is not None:
            return "value", special
        value = self._value(name)
        if value is UNKNOWN:
            return "command", self.variables[name]["from_command"]
        if value is not None:
            return "value", value
        user = self.users().get(self.username) or {}
        fixed = dict(line.split("=", 1) for line in
                     ((self.image.text("/bash_values.txt") if self.image else None) or "").splitlines()
                     if "=" in line)
        fixed.update(UID=str(user.get("uid", 0)), EUID=str(user.get("uid", 0)),
                     BASH=user.get("shell", "/bin/bash"), RANDOM=str(random.randint(0, 32767)))
        if name in fixed:
            return "value", fixed[name]
        known = set(((self.image.text("/bash_variables.txt") if self.image else None) or "").split())
        # One of bash's own we cannot value ($PPID, $SECONDS): as typed. Anything
        # else is unset, and bash expands an unset name to nothing.
        return None if name in known or not self.image else ("unset", "")

    def _special(self, name):
        """bash's special parameters, as an interactive login shell has them."""
        if name == "?":
            return str(self.last_exit)
        if name == "$":
            return str(self._shell_pid())
        if name == "PPID":
            return str(self.reg.session("sshd_pid") or 1)
        if name == "!":
            return str(self._job_table[max(self._job_table)][0]) if self._job_table else ""
        if name == "0":
            return "-bash"                    # a login shell is started as -bash
        if name == "#":
            return "0"
        if name == "-":
            return "himBHs"                   # set flags of an interactive bash 5
        if name in ("@", "*") or name.isdigit():
            return ""                         # a login shell has no arguments
        return None

    def _echo_var(self, name):
        value = self._value(name)
        if value is UNKNOWN:
            return False, None
        if value is None:
            return (True, "") if self.inst.keys("env") else (False, None)
        return True, value
