"""
shell/commands/rules/processes.py -- The process table and jobs: ps, top, htop, kill, pkill, killall, jobs.

A mixin of RuleCore (shell/commands/rulecore.py): `self` is the RuleCore, so
every helper and the session state it holds are available here.
"""
import posixpath
import re
import shlex
from datetime import datetime, timezone

from shell.machine import hardware
from shell.commands import screen

from shell.state.world import Fact
from shell.commands.rules.common import _PS_NUMERIC, _ps_user, _hms


class ProcessRules:

    def _image_proc(self, path):
        """/proc files that follow the declared hardware, then the ones that move with time."""
        if self.hw and path == "/proc/meminfo":
            return hardware.meminfo(self.hw)
        if self.hw and path == "/proc/cpuinfo" and self.hw.get("cpu"):
            return hardware.cpuinfo(self.hw)
        return self._proc_text(path)

    # ── top ────────────────────────────────────────────────────────────────

    def top_options(self, argv):
        """What a `top` command line asks for, or None for a flag top would refuse.

        batch (-b), count (-n), delay (-d), cmdline (-c), user (-u/-U), pids (-p),
        idle (-i turns it off), sort (-o). Flags that only change how top draws on a
        terminal (-H -S -s -E -e -w) are accepted and have no effect here.
        """
        opts = {"batch": False, "count": None, "delay": 3.0, "cmdline": False,
                "user": None, "pids": None, "idle": True, "sort": "cpu", "per_cpu": False}
        takes_value = set("ndpuUoeEw")
        args, i = argv[1:], 0
        while i < len(args):
            a = args[i]
            if not re.fullmatch(r"-[A-Za-z0-9,.%+]+", a):
                return None
            letters, j = a[1:], 0
            while j < len(letters):
                ch = letters[j]
                if ch not in takes_value:
                    if ch == "b": opts["batch"] = True
                    elif ch == "c": opts["cmdline"] = True
                    elif ch == "i": opts["idle"] = False
                    elif ch == "1": opts["per_cpu"] = True
                    elif ch not in "HSsE":
                        return None
                    j += 1
                    continue
                rest = letters[j + 1:]
                if not rest:
                    i += 1
                    rest = args[i] if i < len(args) else ""
                if ch == "n":
                    try: opts["count"] = int(float(rest))
                    except ValueError: return None
                elif ch == "d":
                    try: opts["delay"] = max(float(rest), 0.1)
                    except ValueError: return None
                elif ch in "uU":
                    opts["user"] = rest
                elif ch == "p":
                    try: opts["pids"] = {int(x) for x in rest.split(",") if x}
                    except ValueError: return None
                elif ch == "o":
                    field = rest.lstrip("+-").upper()
                    opts["sort"] = {"%CPU": "cpu", "%MEM": "mem", "PID": "pid", "TIME+": "time",
                                    "TIME": "time"}.get(field, "cpu")
                break
            i += 1
        return opts

    def _loads(self):
        """The three load averages: fixed per session at heart, drifting slowly with the clock,
        so `uptime` ten minutes apart does not print the same numbers."""
        import math
        t = self.reg.now_ns() / 1e9
        busy = sum(r["cpu"] for r in self._rows("") if r["stat"][:1] == "R") / 100    # runnable work
        out = []
        for i, period in enumerate((90, 420, 1500)):
            fade = sum(w * math.exp(-(t - at) / (60, 300, 900)[i]) for at, w in self._load_tail)
            base = busy * (1.0, 0.99, 0.97)[i] + fade + self.reg.prf(f"load{i}", "load", 0, 30) / 100
            wave = 0.06 * math.sin(t / period + i) + 0.03 * math.sin(t / (period * 0.37))
            out.append(max(round(base + wave * (1 if i == 0 else 0.6), 2), 0.0))
        return out

    def _mem_drift(self):
        """kB that move between free memory and the page cache, changing every ten seconds."""
        bucket = int(self.reg.now_ns() / 1e9 // 10)
        return (self.reg.prf(f"memdrift{bucket}", "mem", 0, 6000) - 3000)

    def top_frame(self, tick, height, delay, sort="cpu", opts=None, width=80, color=False):
        """One frame of `top`, from the same rows and memory `ps` and `free` use."""
        if not self.hw:
            return None
        return screen.render_top(
            self._rows("top"), self.hw, self._uptime_line(), tick,
            lambda name, lo, hi: self.reg.prf(name, "top", lo, hi), delay, height, sort,
            user_fmt=_ps_user, opts=opts, width=width, mem_drift=self._mem_drift(), color=color)

    def _uptime_text(self) -> str:
        """`124 days, 03:31:11`, the way htop prints the uptime."""
        delta = self._dt(self.reg.now_ns()) - self._dt(self._boot_ns())
        h, rem = divmod(delta.seconds, 3600)
        m, sec = divmod(rem, 60)
        days = f"{delta.days} day{'s' if delta.days != 1 else ''}, " if delta.days else ""
        return f"{days}{h:02d}:{m:02d}:{sec:02d}"

    def htop_options(self, argv):
        """htop's command line: {"delay", "sort"} for one it would run, else the
        error text it prints. -u, -p, -t, -C and -U change only what is drawn."""
        opts, args, i = {"delay": 1.5, "sort": "cpu"}, argv[1:], 0
        long = {"--delay": "d", "--sort-key": "s", "--user": "u", "--pid": "p",
                "--no-color": "C", "--no-colour": "C", "--tree": "t", "--no-unicode": "U"}
        while i < len(args):
            a = args[i]
            name, eq, val = a.partition("=")
            if a.startswith("--"):
                ch = long.get(name)
                if ch is None:
                    return f"htop: unrecognized option '{name}'"
                letters = ch + (val if eq else "")
            elif a.startswith("-") and len(a) > 1:
                letters = a[1:]
            else:
                return f"htop: invalid option -- '{a[:1]}'" if a else None
            j = 0
            while j < len(letters):
                ch = letters[j]
                if ch in "CtU":
                    j += 1
                    continue
                if ch not in "dspu":
                    return f"htop: invalid option -- '{ch}'"
                value = letters[j + 1:]
                if not value:
                    i += 1
                    if i >= len(args):
                        return f"htop: option requires an argument -- '{ch}'"
                    value = args[i]
                if ch == "d":
                    if not value.isdigit():
                        return None
                    opts["delay"] = max(int(value), 1) / 10      # tenths of a second
                elif ch == "s":
                    opts["sort"] = {"PERCENT_CPU": "cpu", "PERCENT_MEM": "mem", "PID": "pid",
                                    "TIME": "time"}.get(value, "cpu")
                break
            i += 1
        return opts

    def _cmd_htop(self, argv):
        if not self._has("htop"):
            return False, None
        opts = self.htop_options(argv)
        if opts is None:
            return False, None
        self.status = 1
        # Here there is no terminal (the SSH layer draws htop live when there is one),
        # and htop refuses without one, as `ssh host htop` shows on a real machine.
        return True, opts if isinstance(opts, str) else "Error opening terminal: unknown."

    def htop_frame(self, tick, height, width=80, selected=0, sort="cpu"):
        if not self.hw:
            return None
        return screen.render_htop(
            self._rows("htop"), self.hw, self._uptime_text(), self._loads(), tick,
            lambda name, lo, hi: self.reg.prf(name, "htop", lo, hi), height, width, selected,
            sort, user_fmt=_ps_user, mem_drift=self._mem_drift())

    def begin_screen(self):
        """A full-screen program starts: it keeps one PID for all its frames."""
        self._screen_pid = self._new_pid()

    def end_screen(self):
        self._screen_pid = None

    def _cmd_top(self, argv):
        opts = self.top_options(argv)
        if not opts or not self.hw or not self._has("top"):
            return False, None
        # no terminal to draw on (batch mode, a pipe, ssh without -t): frames are printed
        self.begin_screen()
        try:
            frames = [self.top_frame(t, 0, opts["delay"], opts["sort"], opts, width=80)
                      for t in range(opts["count"] or 1)]
        finally:
            self.end_screen()
        return True, "\n".join(frames)

    def _proc_text(self, path):
        """/proc files whose value moves with time or load, else None."""
        if path == "/proc/uptime" and self.hw:
            up = (self.reg.now_ns() - self._boot_ns()) / 1e9
            idle = self.reg.prf("idle", "boot", 90, 99) / 100
            return hardware.uptime_file(up, self.hw["cpus"], idle).rstrip("\n")
        if path == "/proc/loadavg":
            loads = self._loads()
            top = max([p["PID"] for p in self.processes] + [self._shell_pid()])
            return hardware.loadavg(loads, len(self.processes) + 5,
                                    self._next_pid or top + 1).rstrip("\n")
        return None

    # ── processes ──────────────────────────────────────────────────────────

    def _spawn(self, command: str):
        try:
            argv = shlex.split(command)
        except ValueError:
            return False, None
        if not argv or argv[0] not in ("sleep", "nohup"):
            return False, None
        self._jobs += 1
        pid = self._new_pid()
        self._job_table[self._jobs] = (pid, command)
        self._started[pid] = self.reg.now_ns()
        self.reg.commit({Fact("proc", pid, command)}, why=f"spawn {command}")
        self.changed = True
        return True, f"[{self._jobs}] {pid}"

    def _new_pid(self) -> int:
        """PIDs only grow, starting above the base table, like a real kernel."""
        if self._next_pid is None:
            top = max([p["PID"] for p in self.processes] + [self._shell_pid()])
            self._next_pid = top + self.reg.prf("pid", "session", 100, 900)
        self._next_pid += self.reg.prf("pidstep", str(self._next_pid), 1, 3)
        return self._next_pid

    def _shell_pid(self) -> int:
        pid = self.reg.session("shell_pid")
        if pid is None:
            top = max([p["PID"] for p in self.processes] or [1000])
            pid = top + self.reg.prf("shellpid", "session", 1, 99)
        return pid

    def _mem_pct(self, p) -> float:
        """%MEM: the process's RSS against the host's memory, as ps computes it."""
        total = ((self.hw or {}).get("memory_kb") or {}).get("total")
        return round(int(p.get("RSS") or 0) / 1024 / total * 100, 1) if total else float(p.get("MEM") or 0)

    def _rows(self, me: str):
        """The process table: base, the login shell, jobs, then this ps."""
        def hhmm(ns):
            return f"{datetime.fromtimestamp(ns / 1e9, tz=timezone.utc):%H:%M}"

        rows = []
        for p in self.processes:
            if self.inst.get("killed", p["PID"]):
                continue
            minutes = float(p.get("TIME") or 0)
            # init and kthreadd have no parent; kernel threads hang off kthreadd
            ppid = p.get("PPID", 0 if p["PID"] in (1, 2) else 2 if p["COMMAND"].startswith("[") else 1)
            rows.append({"user": p["USER"], "pid": p["PID"], "ppid": ppid,
                         "cpu": float(p.get("CPU") or 0), "mem": self._mem_pct(p),
                         "vsz": int(p.get("VSZ") or 0) // 1024,
                         "rss": int(p.get("RSS") or 0) // 1024, "tty": p["TTY"],
                         "stat": p["STAT"], "start": p["START"], "comm": p.get("COMM"),
                         "time": int(minutes * 60), "cmd": p["COMMAND"].rstrip()})
        bucket = int(self.reg.now_ns() / 1e9 // 300)
        for k in range(self.reg.prf(f"kw{bucket}", "ps", 1, 3)):
            cpu_n, seq = k % max((self.hw or {}).get("cpus", 2), 1), self.reg.prf(f"kn{bucket}{k}", "ps", 0, 9)
            rows.append({"user": "root", "pid": 30000 + self.reg.prf(f"kp{bucket}{k}", "ps", 0, 9000),
                         "ppid": 2, "cpu": 0.0, "mem": 0.0, "vsz": 0, "rss": 0, "tty": "?",
                         "stat": "I", "start": hhmm(bucket * 300 * 10**9), "time": 0, "comm": None,
                         "cmd": f"[kworker/{cpu_n}:{seq}-events]"})
        shell = self._shell_pid()
        sshd = self.reg.session("sshd_pid")
        if sshd is not None:
            rows.append({"user": self.username, "pid": sshd, "ppid": 1, "cpu": 0.0,
                         "mem": 0.2, "vsz": 13788, "rss": 8964, "tty": "?",
                         "stat": "Ss", "start": hhmm(self.reg.epoch_ns), "time": 0,
                         "cmd": f"sshd: {self.username}@{self.reg.session('tty', 'pts/0')}"})
        rows.append({"user": self.username, "pid": shell, "ppid": sshd or 1, "cpu": 0.0,
                     "mem": 0.1, "vsz": 10036, "rss": 5136, "tty": "pts/0",
                     "stat": "Ss", "start": hhmm(self.reg.epoch_ns), "time": 0,
                     "cmd": "-bash"})
        for pid in sorted(self.inst.keys("proc")):
            cmd = self.inst.get("proc", pid)
            small = cmd.split()[0] == "sleep"
            rows.append({"user": self.username, "pid": pid, "ppid": shell, "cpu": 0.0,
                         "mem": 0.0, "vsz": 2516 if small else 7228,
                         "rss": 576 if small else 1820, "tty": "pts/0", "stat": "S",
                         "start": hhmm(self._started.get(pid, self.reg.now_ns())),
                         "time": 0, "cmd": cmd})
        rows.append({"user": self.username, "pid": self._screen_pid or self._new_pid(), "ppid": shell,
                     "cpu": 0.0, "mem": 0.0, "vsz": 5900, "rss": 2828, "tty": "pts/0",
                     "stat": "R+", "start": hhmm(self.reg.now_ns()), "time": 0,
                     "cmd": me})
        # the other stages of `ps aux | grep x` are running too, as the shell forks them
        for stage in self._peers:
            try:
                shown = " ".join(shlex.split(stage))
            except ValueError:
                shown = stage
            rows.append({"user": self.username, "pid": self._new_pid(), "ppid": shell,
                         "cpu": 0.0, "mem": 0.0, "vsz": 6432, "rss": 892, "tty": "pts/0",
                         "stat": "S+", "start": hhmm(self.reg.now_ns()), "time": 0,
                         "cmd": shown})
        return rows

    def _cmd_ps(self, argv):
        style = " ".join(argv[1:])
        if style not in ("", "aux", "-aux", "-ef", "-e", "-A", "ax"):
            return False, None
        rows = self._rows(" ".join(argv))
        if style == "":
            mine = [r for r in rows if r["tty"] == "pts/0"]
            return True, "\n".join(["    PID TTY          TIME CMD"] + [
                f"{r['pid']:>7} {r['tty']:<8} {_hms(r['time'])} {posixpath.basename(r['cmd'].split()[0]).lstrip('-')}"
                for r in mine])
        if style in ("-ef", "-e", "-A"):
            return True, "\n".join(["UID          PID    PPID  C STIME TTY          TIME CMD"] + [
                f"{_ps_user(r['user']):<8} {r['pid']:>7} {r['ppid']:>7} {0:>2} {r['start']:>5} "
                f"{r['tty']:<8} {_hms(r['time'])} {r['cmd']}" for r in rows])
        return True, "\n".join(["USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"] + [
            f"{_ps_user(r['user']):<8} {r['pid']:>7} {r['cpu']:>4.1f} {r['mem']:>4.1f} "
            f"{r['vsz']:>6} {r['rss']:>5} {r['tty']:<8} {r['stat']:<4} {r['start']:>5} "
            f"{r['time'] // 60:>3}:{r['time'] % 60:02d} {r['cmd']}" for r in rows])

    def _live_jobs(self):
        return [(n, pid, cmd) for n, (pid, cmd) in sorted(self._job_table.items())
                if self.inst.get("proc", pid) is not None]

    def _mark(self, n, live):
        """bash marks the newest job `+`, the one before it `-`."""
        numbers = [j for j, _, _ in live]
        return "+" if n == max(numbers) else "-" if len(numbers) > 1 and n == sorted(numbers)[-2] else " "

    def _cmd_kill(self, argv):
        args = argv[1:]
        # a signal name or number is allowed; `-1` (every process) is not ours to answer
        args = [a for a in args if not re.fullmatch(r"-(?:[2-9]|\d\d+|[A-Z]+)", a)]
        if not args or any(not (a.isdigit() or re.fullmatch(r"%\d+", a)) for a in args):
            return False, None
        out = []
        for a in args:
            if a.startswith("%"):
                n = int(a[1:])
                live = self._live_jobs()
                job = next(((j, p, c) for j, p, c in live if j == n), None)
                if job is None:
                    out.append(f"bash: kill: {a}: no such job")
                    continue
                pid, cmd = job[1], job[2]
                self._ended.append(f"[{n}]{self._mark(n, live)}  Terminated              {cmd}")
            else:
                pid = int(a)
                cmd = self.inst.get("proc", pid)
                if cmd is None:
                    base = next((p for p in self.processes if p["PID"] == pid and not self.inst.get("killed", pid)), None)
                    if base is None:
                        out.append(f"bash: kill: ({pid}) - No such process")
                        continue
                    if pid in (1, 2) or base["COMMAND"].startswith("["):
                        return False, None              # init and kernel threads are not ours to end
                    self.reg.commit(add={Fact("killed", pid)}, why=f"kill {pid}")
                    self._note_stopped(pid)
                    self.changed = True
                    continue
            self.reg.commit(remove={Fact("proc", pid, self.inst.get("proc", pid))},
                            why=f"kill {pid}")
            self.changed = True
        self.status = 1 if out else 0
        return True, "\n".join(out)

    def _note_stopped(self, pid):
        """A busy process ended: its load does not vanish from the averages at once."""
        base = next((p for p in self.processes if p["PID"] == pid), None)
        cpu = float((base or {}).get("CPU") or 0)
        if cpu >= 5:
            self._load_tail.append((self.reg.now_ns() / 1e9, cpu / 100))

    def _cmd_pkill(self, argv):
        return self._kill_by_name(argv, "pkill")

    def _cmd_killall(self, argv):
        return self._kill_by_name(argv, "killall")

    def _kill_by_name(self, argv, tool):
        """`pkill [-f] [-SIG] pattern` and `killall name`: end every matching process."""
        args, full = argv[1:], False
        pattern = None
        for a in args:
            if a == "-f" and tool == "pkill":
                full = True
            elif re.fullmatch(r"-(?:\d+|[A-Z]+)", a) or a in ("-u", "-x", "-q", "-w"):
                continue
            elif a.startswith("-") or pattern is not None:
                return False, None
            else:
                pattern = a
        if not pattern:
            return False, None
        me = self._shell_pid()
        hit = []
        for r in self._rows(tool):
            cmd = r["cmd"]
            name = (r.get("comm") or screen.comm(cmd))
            if r["pid"] in (1, 2, me) or cmd.startswith("[") or cmd.startswith(("pkill", "killall")):
                continue
            ok = re.search(pattern, cmd if full else name) if tool == "pkill" else name == pattern
            if ok:
                hit.append(r["pid"])
        if not hit:
            if tool == "killall":
                self.status = 1
                return True, f"{pattern}: no process found"
            self.status = 1
            return True, ""
        for pid in hit:
            cur = self.inst.get("proc", pid)
            if cur is not None:
                self.reg.commit(remove={Fact("proc", pid, cur)}, why=f"{tool} {pid}")
            else:
                self.reg.commit(add={Fact("killed", pid)}, why=f"{tool} {pid}")
                self._note_stopped(pid)
        self.changed = True
        return True, ""

    def _cmd_jobs(self, argv):
        if len(argv) > 1:
            return False, None
        live = self._live_jobs()
        lines = self._ended + [f"[{n}]{self._mark(n, live)}  Running                 {cmd} &"
                               for n, _, cmd in live]
        self._ended = []
        return True, "\n".join(lines)

    def _patch_ps(self, output: str) -> str:
        procs = sorted(self.inst.keys("proc"))
        lines = output.splitlines()
        if not procs or not lines or "PID" not in lines[0]:
            return output
        header = lines[0]
        cols = [(m.start(), m.group()) for m in re.finditer(r"\S+", header)]
        now = datetime.fromtimestamp(self.reg.now_ns() / 1e9, tz=timezone.utc)
        for pid in procs:
            if re.search(rf"(?<!\d){pid}(?!\d)", output):
                continue
            values = {"USER": "root", "UID": "root", "PID": str(pid), "PPID": "1",
                      "%CPU": "0.0", "%MEM": "0.0", "C": "0", "VSZ": "7228",
                      "RSS": "580", "TTY": "pts/0", "STAT": "S", "STIME": f"{now:%H:%M}",
                      "START": f"{now:%H:%M}", "TIME": "0:00",
                      "COMMAND": self.inst.get("proc", pid), "CMD": self.inst.get("proc", pid)}
            row = ""
            for start, title in cols:
                value = values.get(title, "-")
                if title in _PS_NUMERIC:
                    # Numbers end where their header ends, as in real ps
                    end = start + len(title)
                    row = row.ljust(max(len(row) + 1, end - len(value))) + value
                else:
                    row = row.ljust(max(len(row) + 1 if row else 0, start)) + value
            lines.append(row.rstrip())
        return "\n".join(lines)
