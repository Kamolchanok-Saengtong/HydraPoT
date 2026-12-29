"""
shell/session_steps/user.py -- Who the commands run as (su, sudo -u, exit), and full-screen tools.

A mixin of shell.session.Session: every name it uses is the session's own.
"""
import shlex
from shell.commands import compound


class UserSteps:
    def _switch_user(self, name, login):
        """None on success, else the line `su` prints. Commands answer as `name` from now on."""
        user = self.SYSTEM_STATE["users"].get(name)
        if user is None:
            return f"su: user {name} does not exist"
        if user.get("shell", "").endswith(("nologin", "false")):
            return "This account is currently not available."
        self.rulecore.username = name
        self.fs.username = name
        if login:
            self.SYSTEM_STATE["cwd"] = user["home"]
            self.register.oldpwd = None
        return None

    def screen(self, cmd: str):
        """A full-screen command the SSH layer should run live, else None."""
        try:
            argv = shlex.split(compound.strip_comment(cmd.strip()))
        except ValueError:
            return None
        if argv[:1] == ["sudo"]:
            argv = argv[1:]
        opts = self.rulecore.htop_options(argv) if argv[:1] == ["htop"] and self.sw.available("htop") else None
        if isinstance(opts, dict):
            return {"kind": "htop", "delay": opts["delay"], "count": None, "sort": opts["sort"],
                    "begin": self.rulecore.begin_screen, "end": self.rulecore.end_screen,
                    "frame": self.rulecore.htop_frame}
        if argv[:1] != ["top"] or not self.sw.available("top"):
            return None
        opts = self.rulecore.top_options(argv)
        if not opts or opts["batch"]:
            return None
        return {"kind": "top", "delay": opts["delay"], "count": opts["count"], "opts": opts,
                "sort": opts["sort"], "begin": self.rulecore.begin_screen, "end": self.rulecore.end_screen,
                "frame": self.rulecore.top_frame, "hostname": self.config.honeypot.hostname}
