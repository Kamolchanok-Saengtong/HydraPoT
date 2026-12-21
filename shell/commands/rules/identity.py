"""
shell/commands/rules/identity.py -- Users and logins: whoami, id, groups, history, who, w, last, the login banner.

A mixin of RuleCore (shell/commands/rulecore.py): `self` is the RuleCore, so
every helper and the session state it holds are available here.
"""
import random
import re
from datetime import timedelta

from shell.machine import netsim


class IdentityRules:

    def _cmd_whoami(self, argv):
        return (True, self.username) if len(argv) == 1 else (False, None)

    # ── history ────────────────────────────────────────────────────────────

    def note(self, line: str) -> None:
        """Record a line as typed. Cowrie's own `history` also lists this honeypot's
        internal sync commands, so `history` is answered here instead."""
        if line and line.strip():
            self.typed.append(line.strip())

    def _cmd_history(self, argv):
        lines = self.typed[self._hist_from:]
        if len(argv) == 2 and argv[1] == "-c":
            self._hist_from = len(self.typed)
            return True, ""
        if len(argv) == 2 and argv[1].isdigit():
            count = int(argv[1])
            start = max(len(self.typed) - count, self._hist_from)
        elif len(argv) == 1:
            start = self._hist_from
        else:
            return False, None
        base = self._hist_from
        return True, "\n".join(f"{i - base + 1:>5}  {l}"
                               for i, l in enumerate(self.typed[start:], start))

    # ── who is who: id and groups ──────────────────────────────────────────

    def _account(self, name):
        """(uid, gid, [(gid, group)...]) for a user, primary group first; None if unknown."""
        user = self.users().get(name)
        if user is None:
            return None
        groups = self.groups()
        by_gid = {g.get("gid"): n for n, g in groups.items()}
        gid = user.get("gid", user.get("uid", 0))
        listed = [(gid, by_gid.get(gid, name))]
        listed += [(g["gid"], n) for n, g in groups.items()
                   if name in (g.get("members") or []) and g["gid"] != gid]
        return user.get("uid", 0), gid, listed

    def _cmd_id(self, argv):
        flags, names = set(), []
        for a in argv[1:]:
            if re.fullmatch(r"-[ugGn]+", a):
                flags |= set(a[1:])
            elif a.startswith("-"):
                return False, None
            else:
                names.append(a)
        if len(names) > 1 or len(flags & set("ugG")) > 1 or (flags and not flags & set("ugG")):
            return False, None
        who = names[0] if names else self.username
        acct = self._account(who)
        if acct is None:
            return True, f"id: \u2018{who}\u2019: no such user"
        uid, gid, listed = acct
        if "u" in flags:
            return True, who if "n" in flags else str(uid)
        if "g" in flags:
            return True, listed[0][1] if "n" in flags else str(gid)
        if "G" in flags:
            return True, " ".join(n if "n" in flags else str(g) for g, n in listed)
        groups = ",".join(f"{g}({n})" for g, n in listed)
        return True, f"uid={uid}({who}) gid={gid}({listed[0][1]}) groups={groups}"

    def _cmd_groups(self, argv):
        names = argv[1:]
        if any(n.startswith("-") for n in names):
            return False, None
        lines = []
        for who in names or [self.username]:
            acct = self._account(who)
            if acct is None:
                lines.append(f"groups: \u2018{who}\u2019: no such user")
                continue
            text = " ".join(n for _, n in acct[2])
            lines.append(f"{who} : {text}" if names else text)
        return True, "\n".join(lines)

    def _cmd_who(self, argv):
        if len(argv) != 1 or self.reg.session("ip") is None:
            return False, None
        dt = self._dt(self.reg.session("login_ns"))
        return True, (f"{self.reg.session('user'):<8} {self.reg.session('tty'):<12} "
                      f"{dt:%Y-%m-%d %H:%M} ({self.reg.session('ip')})")

    def _cmd_w(self, argv):
        if len(argv) != 1 or self.reg.session("ip") is None:
            return False, None
        dt = self._dt(self.reg.session("login_ns"))
        return True, "\n".join([
            self._uptime_line(),
            "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT",
            f"{self.reg.session('user'):<8} {self.reg.session('tty'):<8} "
            f"{self.reg.session('ip'):<16} {dt:%H:%M}   {'0.00s':>6} {'0.04s':>6} {'0.00s':>6} w"])

    def login_history(self):
        """Earlier logins, newest first: [(user, ip, datetime, minutes)]. Made up once from the
        machine id, so `last` and the `Last login:` line agree at every login."""
        if not self.boot_id:
            return []
        rng = random.Random(self.boot_id + "logins")
        staff = next((n for n, u in sorted(self.users().items(), key=lambda kv: kv[1].get("uid", 0))
                      if u.get("uid", 0) >= 1000 and u.get("shell", "").endswith("sh")), None)
        boot, now = self._dt(self._boot_ns()), self._dt(self.reg.now_ns())
        span = max((now - boot).total_seconds() - 86400, 3600)
        out = []
        for k in range(5):
            user = staff if (k % 3 == 1 and staff) else "root"
            ip = (f"10.{rng.randint(0, 40)}.{rng.randint(0, 250)}.{rng.randint(2, 250)}" if user != "root"
                  else netsim._public(rng))
            when = boot + timedelta(seconds=span * (k + 1) / 5.5 + rng.randint(0, 40000))
            if when < now - timedelta(hours=2):
                out.append((user, ip, when, rng.randint(1, 95)))
        # the attacker's own earlier visits are real: they replace any made-up login near them
        out = [e for e in out if all(abs((e[2] - r[2]).total_seconds()) > 7200 for r in self.prior_logins)]
        return sorted(out + list(self.prior_logins), key=lambda e: e[2], reverse=True)

    def motd(self, os_banner: str, term: bool = True) -> str:
        """What a Ubuntu 20.04 server prints at login, built from this machine's own numbers."""
        info = self.image.os_release() if self.image else {}
        now = self._dt(self.reg.now_ns())
        disk = next((d for d in (self.hw or {}).get("disks", []) if d["mount"] == "/"), None)
        mem = (self.hw or {}).get("memory_kb", {})
        iface = (self.net or {}).get("interface", "eth0")
        lines = [f"Welcome to {info.get('PRETTY_NAME', os_banner)} (GNU/Linux {self.kernel} x86_64)", "",
                 " * Documentation:  https://help.ubuntu.com",
                 " * Management:     https://landscape.canonical.com",
                 " * Support:        https://ubuntu.com/advantage", ""]
        if disk and mem:
            used = mem["total"] - mem["free"] - mem["buffers"] - mem["cached"] - mem["sreclaimable"]
            swap = mem["swap_total"] - mem["swap_free"]
            left = [("System load:", f"{self._loads()[0]:.2f}"),
                    ("Usage of /:", f"{100 * disk['used_kb'] / (disk['used_kb'] + disk['avail_kb']):.1f}% of "
                                    f"{disk['size_kb'] / 1048576:.2f}GB"),
                    ("Memory usage:", f"{round(100 * used / mem['total'])}%"),
                    ("Swap usage:", f"{round(100 * swap / max(mem['swap_total'], 1))}%")]
            right = [("Processes:", str(len(self._rows("")))), ("Users logged in:", "1"),
                     (f"IPv4 address for {iface}:", str(self.reg.session("local_ip") or ""))]
            lines.append(f"  System information as of {now:%a %b} {now.day:>2} {now:%H:%M:%S} UTC {now:%Y}")
            lines.append("")
            for i in range(len(left)):
                l = f"{left[i][0]:<14}{left[i][1]}"
                r = f"{right[i][0]:<26}{right[i][1]}" if i < len(right) else ""
                lines.append(f"  {l:<33}{r}".rstrip())
            lines += ["", "0 updates can be applied immediately.", ""]
        prev = next((e for e in self.login_history() if e[0] == self.username), None)
        if prev:
            lines += ["", f"Last login: {prev[2]:%a %b} {prev[2].day:>2} {prev[2]:%H:%M:%S %Y} from {prev[1]}"]
        return "\n".join(lines) + "\n"

    def _cmd_last(self, argv):
        if len(argv) != 1 or self.reg.session("ip") is None:
            return False, None
        login, boot = self._dt(self.reg.session("login_ns")), self._dt(self._boot_ns())

        def when(dt):
            return f"{dt:%a %b} {dt.day:>2} {dt:%H:%M}"
        rows = [f"{self.reg.session('user'):<8} {self.reg.session('tty'):<12} "
                f"{self.reg.session('ip'):<16} {when(login)}   still logged in"]
        for n, (user, ip, at, minutes) in enumerate(self.login_history()):
            end = at + timedelta(minutes=minutes)
            rows.append(f"{user:<8} {'pts/' + str(n % 3):<12} {ip:<16} {when(at)} - {end:%H:%M}  "
                        f"({minutes // 60:02d}:{minutes % 60:02d})")
        rows.append(f"{'reboot':<8} {'system boot':<12} {self.kernel[:16]:<16} {when(boot)}   still running")
        return True, "\n".join(rows + ["", f"wtmp begins {boot:%a %b} {boot.day:>2} {boot:%H:%M:%S %Y}"])

    def live_lines(self, path: str) -> bytes:
        """Lines this session added to a log: the login, then sudo events."""
        if path != "/var/log/auth.log" or self.reg.session("ip") is None:
            return b""
        stamp, pid = self._syslog(self.reg.session("login_ns")), self.reg.session("sshd_pid")
        user, ip = self.reg.session("user"), self.reg.session("ip")
        logind = next((p["PID"] for p in self.processes
                       if "systemd-logind" in p["COMMAND"]), None) or self.reg.prf(
                           "logind_pid", "boot", 500, 900)
        lines = [f"{stamp} sshd[{pid}]: Accepted password for {user} from {ip} "
                 f"port {self.reg.session('port')} ssh2",
                 f"{stamp} sshd[{pid}]: pam_unix(sshd:session): session opened for user "
                 f"{user} by (uid=0)",
                 f"{stamp} systemd-logind[{logind}]: New session "
                 f"{self.reg.session('logind_session')} of user {user}."]
        lines += [self.inst.get("event", k) for k in sorted(self.inst.keys("event"))]
        return ("\n".join(lines) + "\n").encode()
