"""
shell/commands/rules/system.py -- The machine as a whole: free, nproc, lscpu, nvidia-smi, df, mount, lsb_release, hostnamectl, uptime, crontab.

A mixin of RuleCore (shell/commands/rulecore.py): `self` is the RuleCore, so
every helper and the session state it holds are available here.
"""
import posixpath
import re
import shlex
from datetime import datetime, timezone

from core import snapshot as image_snapshot
from shell.machine import gpu, hardware


class SystemRules:

    # ── the machine: free, df, nproc, and the /proc files that change ──────

    def _cmd_free(self, argv):
        if not self._has("free"):
            return False, None
        if not self.hw:
            return False, None
        out = hardware.free(self.hw, argv, self._mem_drift())
        return (True, out) if out else (False, None)

    def _cmd_nproc(self, argv):
        if not self._has("nproc"):
            return False, None
        return (True, str(self.hw["cpus"])) if self.hw and len(argv) == 1 else (False, None)

    def _cmd_lscpu(self, argv):
        if not self._has("lscpu") or not self.hw:
            return False, None
        out = hardware.lscpu(self.hw, argv)
        return (True, out) if out else (False, None)

    def _gpu_trainers(self):
        """{gpu index: pid} for the training processes still in the table, lowest pid first."""
        pids = sorted(r["pid"] for r in self._rows("") if "train.py" in (r.get("cmd") or "")
                      and "torchrun" not in r["cmd"] and "grep" not in r["cmd"].split()[0])
        return dict(enumerate(pids))

    def _cmd_nvidia_smi(self, argv):
        g = (self.hw or {}).get("gpus")
        if not g or not self._has("nvidia-smi"):
            return False, None
        out = gpu.smi({**g, "cpus": self.hw.get("cpus", 2)}, self.boot_id or "", self.reg.now_ns() / 1e9, self._gpu_trainers(), argv)
        return (True, out) if out else (False, None)

    def _cmd_df(self, argv):
        if not self._has("df"):
            return False, None
        disks = (self.hw or {}).get("disks")
        if not disks:
            return False, None

        def mounted_on(arg):
            path, best = self._resolve(arg), None
            for d in disks:
                m = d["mount"]
                if path == m or path.startswith(m.rstrip("/") + "/") or m == "/":
                    if best is None or len(m) > len(best):
                        best = m
            return best if self._kind(path) is not None or path == "/" else None
        out = hardware.df(disks, argv, mounted_on, self.hw["memory_kb"]["total"])
        return (True, out) if out else (False, None)

    def _cmd_mount(self, argv):
        if len(argv) != 1 or not self.hw or not self._has("mount"):
            return False, None
        uid = (self.users().get(self.username) or {}).get("uid", 0)
        return True, hardware.mount_lines(self.hw["disks"], self.hw["memory_kb"]["total"], uid)

    def _has(self, name: str) -> bool:
        """Is this command on the host? The image decides (plus what the operator adds)."""
        return self.tools is None or self.tools.available(name)

    def _lsb(self):
        text = (self.image.text("/etc/lsb-release") or "") if self.image else ""
        f = dict(l.split("=", 1) for l in text.splitlines() if "=" in l)
        f = {k: v.strip('"') for k, v in f.items()}
        if not f:
            return None
        return {"i": ("Distributor ID", f.get("DISTRIB_ID", "")),
                "d": ("Description", f.get("DISTRIB_DESCRIPTION", "")),
                "r": ("Release", f.get("DISTRIB_RELEASE", "")),
                "c": ("Codename", f.get("DISTRIB_CODENAME", ""))}

    def _cmd_lsb_release(self, argv):
        fields = self._lsb()
        if not fields or not self._has("lsb_release"):
            return False, None
        short, picks = False, []
        for a in argv[1:]:
            if not re.fullmatch(r"-[aidrcs]+", a):
                return False, None
            for ch in a[1:]:
                if ch == "s":
                    short = True
                elif ch == "a":
                    picks += ["i", "d", "r", "c"]
                else:
                    picks.append(ch)
        if not picks:
            return True, "No LSB modules are available."
        lines = [v if short else f"{k}:\t{v}" for k, v in (fields[p] for p in picks)]
        if any(a.startswith("-") and "a" in a for a in argv[1:]):
            lines.insert(0, "No LSB modules are available.")
        return True, "\n".join(lines)

    def _cmd_hostnamectl(self, argv):
        pretty = (self.image.os_release().get("PRETTY_NAME") if self.image else None) or self.os_name
        if (len(argv) > 2 or (len(argv) == 2 and argv[1] != "status") or not pretty
                or not self.machine_id or not self._has("hostnamectl")):
            return False, None
        rows = [("Static hostname", self.hostname), ("Icon name", "computer-vm"),
                ("Chassis", "vm"), ("Machine ID", self.machine_id), ("Boot ID", self.boot_id),
                ("Virtualization", "kvm"), ("Operating System", pretty),
                ("Kernel", f"Linux {self.kernel}"), ("Architecture", "x86-64")]
        return True, "\n".join(f"{k:>18}: {v}" for k, v in rows)

    # ── this login: who / w / last / uptime / auth.log ─────────────────────

    def _dt(self, ns):
        return datetime.fromtimestamp(ns / 1e9, tz=timezone.utc)

    def _syslog(self, ns):
        dt = self._dt(ns)
        return f"{dt:%b} {dt.day:>2} {dt:%H:%M:%S} {self.hostname}"

    def _boot_ns(self) -> int:
        """Boot time agrees with ps: pid 1's START, at an hour fixed by the host's boot id."""
        now = self._dt(self.reg.now_ns())
        first = next((p for p in self.processes if p["PID"] == 1), None)
        if first and self.boot_id:
            try:
                return int(image_snapshot.boot_datetime(first["START"], self.boot_id, now)
                           .timestamp() * 1e9)
            except ValueError:
                pass
        return self.reg.epoch_ns - self.reg.prf("uptime", "boot", 3, 200) * 86_400 * 10**9

    def _uptime_line(self) -> str:
        now = self._dt(self.reg.now_ns())
        delta = now - self._dt(self._boot_ns())
        h, m = divmod(delta.seconds // 60, 60)
        up = (f"{delta.days} day{'s' if delta.days != 1 else ''}, {h:2d}:{m:02d}"
              if delta.days else f"{h:2d}:{m:02d}")
        loads = self._loads()
        users = 1 if self.reg.session("ip") is not None else 0
        return (f" {now:%H:%M:%S} up {up},  {users} user{'s' if users != 1 else ''},  "
                f"load average: {loads[0]:.2f}, {loads[1]:.2f}, {loads[2]:.2f}")

    def _cmd_uptime(self, argv):
        return (True, self._uptime_line()) if len(argv) == 1 else (False, None)

    def _cmd_crontab(self, argv):
        """`crontab -l`, `-r`, and installing a file, kept as the account's crontab file."""
        user = self.username
        path = f"/var/spool/cron/crontabs/{user}"
        args = argv[1:]
        if args == ["-l"] or args == ["-r"]:
            data = self.inst.get("content", path)
            if self._kind(path) != "file" or data is None:
                self.status = 1
                return True, f"no crontab for {user}"
            if args == ["-r"]:
                self.reg.delete_record(path)
                self.changed = True
                self._replay(f"rm -f {shlex.quote(path)}")
                return True, ""
            return True, data.decode("utf-8", "replace").rstrip("\n")
        if len(args) == 1 and not args[0].startswith("-"):
            src = self._resolve(args[0])
            real = self._target(src) if self._kind(src) else None
            data = self.inst.get("content", real) if real else None
            if real is None:
                if self._missing(src):
                    self.status = 1
                    return True, f"{args[0]}: No such file or directory"
                return False, None
            if data is None:
                return False, None
            folder = posixpath.dirname(path)
            if self._kind(folder) != "dir":
                self._cmd_mkdir(["mkdir", "-p", folder])
            add, remove = self._fresh(path, "file", 0o600, content=data), set()
            old = self._kind(path)
            if old is not None:
                remove |= {f for f in self.inst.facts() if f.key == path and f.rel != "listed"}
            if not self.reg.commit(add, remove, why="crontab install"):
                return False, None
            self.changed = True
            self._replay(f"cp {shlex.quote(real)} {shlex.quote(path)}")
            return True, ""
        return False, None
