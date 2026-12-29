"""
shell/commands/rulecore.py — commands answered straight from the world-state.

Implements the rule core of Section IV-A in Gil et al., "OSCAR: Provably
Consistent LLM Honeypots via Ontology-Constrained Response Generation",
IEEE TDSC 2026 (DOI 10.1109/TDSC.2026.3749501): high-frequency commands whose
answer is a fact are rendered from the register, so sizes, modes, times,
inodes, links, variables and processes always agree with what the session
established. Output formats copy a real Ubuntu 20.04 host byte for byte.

Contract, as responders.py:
    -> (True,  output)  handled; this is the answer
    -> (False, None)    not determined by the world-state; route as before

A command is only answered when the register fully knows the answer; anything
touching paths it does not own falls through to Cowrie or a model. `patch`
then repairs those answers for listings and the process table.

This file holds the dispatch core: parsing, expansion, pipelines, redirects,
`test`, and running scripts. The commands themselves are mixins in
shell/commands/rules/, one file per topic; a command `foo` is the method
`_cmd_foo` and is found by name, so adding one never touches this file.
"""
import fnmatch
import posixpath
import re
import shlex

from shell.commands import pipeline
from shell.commands.expansion import expand_for_cowrie
from shell.commands.compound import failed as _printed_an_error
from shell.state.world import Fact
from shell.commands.rules.common import _SPECIAL
from shell.commands.rules import (EnvironmentRules, FileEditRules, FileInfoRules, IdentityRules,
                                  InstalledRules, NetworkRules, PathRules, ProcessRules,
                                  SystemRules)


class RuleCore(PathRules, FileInfoRules, FileEditRules, SystemRules, InstalledRules,
               IdentityRules, NetworkRules, ProcessRules, EnvironmentRules):
    """One session's fact-backed commands.

        rc = RuleCore(register, fs, hostname="psu", users=lambda: state["users"])
        rc.answer("stat key.pem")       -> (True, "  File: key.pem\\n  Size: ...")
    """

    def __init__(self, register, fs, hostname: str, users=None, variables=None,
                 username: str = "root", device: str = "801h/2049d",
                 processes=(), kernel: str = "5.15.0-generic", materializer=None, tools=None,
                 hardware_spec=None, network_spec=None, os_name: str = "", groups=None,
                 image=None, machine_id: str = "", boot_id: str = "", extra_packages=()):
        self.reg = register
        self.fs = fs
        self.hostname = hostname
        self.users = users or (lambda: {})
        self.variables = variables if variables is not None else {}
        self.username = username
        self.last_exit = 0            # $? : the status of the line's last command
        self.device = device
        self.changed = False          # the last answer changed the state
        self._peers = []              # later stages of the pipe being answered
        self._screen_pid = None       # pid of the full-screen program being drawn
        self.typed = []               # lines the attacker entered this session, for `history`
        self._load_tail = []          # (when, load) of work the attacker stopped; the averages fade it out
        self.prior_logins = []        # [(user, ip, datetime, minutes)] this address's earlier visits
        self._hist_from = 0
        self._jobs = 0
        self._job_table = {}          # job number -> (pid, command), for `jobs` and `kill %N`
        self._ended = []              # jobs killed since `jobs` last ran, reported once
        self._next_pid = None
        self._started = {}            # pid -> spawn time (ns), for ps START
        # Base process table (Cowrie's data: VSZ/RSS bytes, TIME minutes)
        self.processes = sorted(processes, key=lambda p: p["PID"])
        self.kernel = kernel
        self.materializer = materializer
        self.tools = tools            # what is installed: path_of(name), kind(name)
        self.hw = hardware_spec       # system_state.hardware: free, df, nproc, /proc
        self.net = network_spec       # system_state.network: ifconfig, ip, netstat, ss
        self.os_name = os_name
        self.image = image            # core.snapshot.Snapshot: the image's lsb-release
        self.machine_id, self.boot_id = machine_id, boot_id
        self.extra_packages = list(extra_packages or [])
        self._quiet = False
        self.groups = groups or (lambda: {})
        # Cowrie-safe commands that reproduce the last answer's change in Cowrie's own
        # filesystem: absolute quoted paths, no -p or ~ (Cowrie's mkdir lacks both)
        self.sync_cmds = []
        # Exit status of the last answer, for `&&` and `||`: None until a handler sets
        # it, then read back from the output; handled_last says the answer was ours
        self.status = None
        self.handled_last = False

    @property
    def inst(self):
        return self.reg.inst

    # ── entry points ───────────────────────────────────────────────────────

    def _replay(self, *cmds):
        self.sync_cmds.extend(cmds)

    def answer(self, cmd: str):
        self.changed = False
        self.sync_cmds = []
        self.status = None
        handled, out = self._answer(cmd)
        self.handled_last = handled
        if handled and self.status is None:
            self.status = 1 if _printed_an_error(out) else 0
        return handled, out

    def _answer(self, cmd: str):
        text = cmd.strip()
        # Same answer with or without sudo, as routing treats it (flags like -u differ)
        if text.startswith("sudo ") and not text[5:].lstrip().startswith("-"):
            text = text[5:].strip()
        quiet = False
        stderr = re.search(r"\s+2>\s*/dev/null\s*$", text)
        if stderr:                       # the shell discards stderr: errors never print
            text, quiet = text[:stderr.start()], True
        self._quiet = quiet
        if "$" in text or "~" in text:
            # Names we can value are written in, as bash does before it runs the line.
            # A $(...) or an unvalued name stays, and declines below as before.
            text = expand_for_cowrie(text, self.expansion)
        redirect = self._redirect(text)
        if redirect is not None:
            return redirect
        stages = pipeline.split_pipes(text)
        if stages:
            return self._pipeline(stages)
        # operators only count outside quotes: `bash -c 'a && b'` is one command
        bare = re.sub(r"""'[^']*'|"(?:[^"\\]|\\.)*\"""", "", text)
        if not text or _SPECIAL & set(bare) or "$(" in text or "&&" in bare:
            return False, None
        if text.endswith("&"):
            return self._spawn(text[:-1].strip())
        if "&" in bare:
            return False, None
        m = re.fullmatch(r"echo\s+\$\{?(\w+)\}?", text)
        if m:
            return self._echo_var(m.group(1))
        if "$" in text:
            return False, None
        words = self._words(text)
        if not words:
            return False, None
        argv = self._expand(words)
        if argv is None or not argv:
            return False, None
        if "/" in argv[0]:
            return self._run_path(argv)
        if self.username != "root":
            denied = self._permission_denied(argv)
            if denied:
                return True, denied
        handler = getattr(self, "_cmd_" + argv[0].replace("-", "_"), None)
        if not handler:
            return False, None
        handled, out = handler(argv)
        if handled and quiet and out:
            out = "\n".join(l for l in out.split("\n") if not l.startswith(f"{argv[0]}: "))
        return handled, out

    # First commands whose answer is read from the register and changes nothing,
    # so running one as the head of a pipe leaves no side effect to undo.
    _PIPE_SOURCES = frozenset({"ps", "cat", "ls", "who", "w", "last", "uptime", "find",
                               "grep", "head", "tail", "wc", "stat", "du", "echo", "pwd",
                               "printenv", "env", "md5sum", "sha1sum", "sha256sum", "id",
                               "netstat", "ss", "ifconfig", "ip", "free", "df", "hostname",
                               "lsb_release", "hostnamectl", "nproc", "groups", "top", "history", "dpkg", "apt", "whoami", "mount", "nvidia-smi", "lscpu"})

    def _pipeline(self, stages):
        """`source | filter | ...`: the register answers the source, the filters run exactly.

        Declines (None) unless every stage is modelled, so anything else keeps its old path.
        """
        try:
            head = shlex.split(stages[0])
        except ValueError:
            return False, None
        if head[:1] == ["sudo"]:
            head = head[1:]
        if not head or head[0] not in self._PIPE_SOURCES:
            return False, None
        first = stages[0]
        if head[0] == "ls" and not any(a.startswith("-") and set(a[1:]) & set("l1C") for a in head[1:]):
            # into a pipe, ls prints one name per line, as `ls -1`
            first = re.sub(r"\bls\b", "ls -1", first, count=1)
        self._peers = stages[1:]          # `ps` lists the filters running beside it
        try:
            handled, data = self._answer(first)
        finally:
            self._peers = []
        if not handled or data is None or _printed_an_error(data):
            return False, None            # stderr is not piped: let the old path show it
        status = 0
        for stage in stages[1:]:
            done = pipeline.run_filter(stage, data)
            if done is None:
                return False, None
            data, status = done
        self.status = status
        return True, data

    def patch(self, cmd: str, output: str) -> str:
        """Repair an answer Cowrie or a model gave so it agrees with the register."""
        try:
            argv = shlex.split(cmd.strip())
        except ValueError:
            return output
        if argv[:1] == ["sudo"] and argv[1:2] and not argv[1].startswith("-"):
            argv = argv[1:]
        if not argv or _SPECIAL & set(cmd):
            return output
        if argv[0] == "ps":
            return self._patch_ps(output)
        if argv[0] == "ls":
            return self._patch_ls(argv, output)
        return output

    # ── what the register owns ─────────────────────────────────────────────

    _WORD = re.compile(r"""(?:'[^']*'|"(?:[^"\\]|\\.)*"|\\.|[^\s'"\\])+""")

    def _words(self, text):
        """[(value, quoted)]: shlex's words, plus whether the shell would expand them."""
        out = []
        for m in self._WORD.finditer(text):
            raw = m.group(0)
            try:
                value = shlex.split(raw)[0]
            except (ValueError, IndexError):
                return None
            out.append((value, any(c in raw for c in "'\"\\")))
        return out

    def _expand(self, words):
        """What the shell does before a command runs: ~ and one-level globs.

        Quoted words are left alone. None when a glob names a directory the
        register does not fully know.
        """
        out = [words[0][0] if words[0][1] else self._tilde(words[0][0])]
        for arg, quoted in words[1:]:
            if quoted:
                out.append(arg)
                continue
            arg = self._tilde(arg)
            if arg.startswith("-") or not any(c in arg for c in "*?["):
                out.append(arg)
                continue
            only_dirs = arg.endswith("/")
            head, pattern = posixpath.split(arg.rstrip("/"))
            if any(c in head for c in "*?["):
                hits = self._glob_path(arg.rstrip("/"))
                if hits is None:
                    return None
                if only_dirs:
                    hits = [h for h in hits if self._kind(self._resolve(h)) == "dir"]
                out += [h + ("/" if only_dirs else "") for h in hits] or [arg]
                continue
            directory = self._resolve(head if head else self.reg.cwd())
            if self._kind(directory) != "dir" or not self._closed(directory):
                return None
            names = [n for n in self._children(directory)
                     if pattern.startswith(".") or not n.startswith(".")]
            hits = sorted(fnmatch.filter(names, pattern),
                          key=lambda n: n.lower().lstrip("."))
            if only_dirs:                     # `*/` matches directories only
                hits = [n for n in hits if self._kind(posixpath.join(directory, n)) == "dir"]
            suffix = "/" if only_dirs else ""
            # an unmatched pattern stays literal, as in bash
            out += [posixpath.join(head, n) + suffix if head else n + suffix for n in hits] or [arg]
        return out

    def _glob_path(self, arg):
        """Expand a pattern whose directory part holds a glob too, one path
        component at a time. None when a directory on the way is not fully known."""
        absolute = arg.startswith("/")
        cur = [("/" if absolute else self.reg.cwd(), "/" if absolute else "")]
        comps = [c for c in arg.split("/") if c]
        for i, comp in enumerate(comps):
            last = i == len(comps) - 1
            nxt = []
            for directory, shown in cur:
                if not any(c in comp for c in "*?["):
                    path = posixpath.join(directory, comp)
                    if self._kind(path) is not None and (last or self._kind(path) == "dir"):
                        nxt.append((path, shown + comp + ("" if last else "/")))
                    continue
                directory = self._resolve(directory)      # load it from the design first
                if self._kind(directory) != "dir" or not self._closed(directory):
                    return None
                names = [n for n in self._children(directory)
                         if comp.startswith(".") or not n.startswith(".")]
                for n in sorted(fnmatch.filter(names, comp), key=lambda n: n.lower().lstrip(".")):
                    path = posixpath.join(directory, n)
                    if last or self._kind(path) == "dir":
                        nxt.append((path, shown + n + ("" if last else "/")))
            cur = nxt
        return [shown for _, shown in cur]

    _BIN_DIRS = ("/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin")

    def _run_path(self, argv):
        """`./x`, `/tmp/x`, `/bin/ls`: a command named by path."""
        path = self._resolve(argv[0])
        if self._virtual(path):
            return False, None
        handler = getattr(self, "_cmd_" + posixpath.basename(path).replace("-", "_"), None)
        if posixpath.dirname(path) in self._BIN_DIRS and handler:
            return handler([posixpath.basename(path)] + argv[1:])
        if self._kind(path) is None and self._missing(path):
            self.status = 127
            return True, f"bash: {argv[0]}: No such file or directory"
        if self._kind(path) == "file":
            return self._script(path, " ".join(argv))
        return False, None

    # ── scripts: run only what every line of can be answered ───────────────

    _depth = 0

    def _script(self, path, shown):
        """Run a shell script held in the register, or None-answer if any line is beyond us."""
        data = self.inst.get("content", self._target(path) or path)
        if data is None or b"\x00" in data or self._depth >= 5:
            return False, None
        text = data.decode("utf-8", "replace")
        first = text.splitlines()[0] if text else ""
        if first.startswith("#!") and not re.match(r"#!\s*(/usr)?/bin/(env\s+)?(ba)?sh\b", first):
            return False, None                    # another interpreter
        return self._run_lines(text.splitlines())

    def _run_lines(self, lines):
        lines = [l.strip() for l in lines]
        lines = [l for l in lines if l and not l.startswith("#")]
        point = (self.reg.checkpoint(), self._jobs, self._next_pid, dict(self._started),
                 self.changed, list(self.sync_cmds), dict(self._job_table), list(self._ended))
        self._depth += 1
        outs, status = [], 0
        try:
            for line in lines:
                if line == "exit" or line.startswith("exit "):
                    break
                handled, out, status = self._run_line(line)
                if not handled:
                    self.reg.rollback(point[0])
                    self._jobs, self._next_pid, self._started = point[1], point[2], point[3]
                    self.changed, self.sync_cmds = point[4], point[5]
                    self._job_table, self._ended = point[6], point[7]
                    return False, None
                if out:
                    outs.append(out)
        finally:
            self._depth -= 1
        self.status = status
        return True, "\n".join(outs)

    def _run_line(self, line):
        """(handled, output, exit status) for one script line, `&&`/`||`/`;` included."""
        from shell.commands import compound
        parts = compound.split(line) or [(line, None)]
        outs, ok, status = [], True, 0
        for seg, op in parts:
            if not compound.runs(op, ok):
                continue
            verdict = self.test_status(seg)
            if verdict is not None:
                ok, status = verdict, 0 if verdict else 1
                continue
            self.status = None
            handled, out = self._answer(seg)
            if not handled:
                return False, None, 0
            status = self.status if self.status is not None else (1 if _printed_an_error(out) else 0)
            ok = status == 0
            if out:
                outs.append(out)
        return True, "\n".join(outs), status

    def _cmd_bash(self, argv):
        """`bash file`, `bash -c 'cmds'` (and sh)."""
        args = argv[1:]
        if args[:1] == ["-c"] and len(args) >= 2:
            return self._run_lines([args[1]])
        if args and not args[0].startswith("-"):
            path = self._resolve(args[0])
            if self._kind(path) is None:
                if self._missing(path):
                    self.status = 127
                    return True, f"{argv[0]}: {args[0]}: No such file or directory"
                return False, None
            return self._script(path, args[0])
        return False, None

    _cmd_sh = _cmd_bash

    def _cmd_echo(self, argv):
        words = argv[1:]
        newline = not (words and words[0] == "-n")
        if not newline:
            words = words[1:]
        if any(w.startswith("-") and len(w) > 1 and set(w[1:]) <= set("neE") for w in words[:1]):
            return False, None                    # -e/-E change what is printed
        return True, " ".join(words)

    # ── Tab completion ────────────────────────────────

    def completions(self, line: str, pos: int):
        """(start, names): what could finish the word before `pos`, read from this session's
        own filesystem so a Tab never shows a name `ls` would not."""
        head = line[:pos]
        start = len(head) - len(re.split(r"(?<!\\)\s", head)[-1])
        word = head[start:].replace("\\ ", " ")
        segment = re.split(r"[;&|]\s*", head)[-1]
        at_command = len(segment.split()) <= (0 if segment.endswith(" ") else 1) and "/" not in word
        if at_command:
            path = self._value("PATH")
            path = path if isinstance(path, str) else ""     # unset, or set to $(cmd)
            names = {n for d in path.split(":") if d for n in self._children(d)}
            out = sorted(n for n in names if n.startswith(word))
            return start, [self._quote(n) for n in out]
        folder, _, base = word.rpartition("/")
        shown = folder + "/" if "/" in word else ""
        directory = self._resolve(folder or ("/" if word.startswith("/") else "."))
        if self._kind(directory) != "dir":
            return start, []
        out = []
        for n in self._children(directory):
            if not n.startswith(base) or (n.startswith(".") and not base.startswith(".")):
                continue
            out.append(self._quote(shown + n) + ("/" if self._kind(posixpath.join(directory, n)) == "dir" else ""))
        return start, out

    @staticmethod
    def _quote(name: str) -> str:
        return re.sub(r"([ '\"()&;$`!])", r"\\\1", name)

    def test_status(self, text):
        """True/False for `test ...` and `[ ... ]` on state the register holds, else None."""
        if "$" in text or "&" in text or "|" in text or ";" in text:
            return None
        try:
            argv = shlex.split(text)
        except ValueError:
            return None
        if argv[:1] == ["["]:
            if argv[-1:] != ["]"]:
                return None
            argv = argv[1:-1]
        elif argv[:1] == ["test"]:
            argv = argv[1:]
        else:
            return None
        negate = argv[:1] == ["!"]
        result = self._test(argv[1:] if negate else argv)
        return None if result is None else result != negate

    def _test(self, a):
        unary = {"-e", "-f", "-d", "-s", "-r", "-w", "-x", "-L", "-h", "-z", "-n"}
        if len(a) == 2 and a[0] in ("-z", "-n"):
            return (a[1] == "") == (a[0] == "-z")
        if len(a) == 2 and a[0] in unary:
            path = self._resolve(a[1])
            kind = self._kind(path)
            if kind is None:
                return False if self._missing(path) else None
            real = self._target(path)
            if a[0] in ("-L", "-h"):
                return kind == "symlink"
            if real is None:
                return None
            if a[0] == "-e":
                return True
            if a[0] == "-f":
                return self._kind(real) == "file"
            if a[0] == "-d":
                return self._kind(real) == "dir"
            if a[0] == "-s":
                return self._size(real) > 0
            mode = self.inst.get("mode", real)
            if mode is None:
                return None
            if a[0] in ("-r", "-w"):
                return True                    # root reads and writes anything
            return self._kind(real) == "dir" or bool(mode & 0o111)
        if len(a) == 3 and a[1] in ("=", "==", "!="):
            return (a[0] == a[2]) == (a[1] != "!=")
        if len(a) == 3 and a[1] in ("-eq", "-ne", "-gt", "-lt", "-ge", "-le"):
            try:
                x, y = int(a[0]), int(a[2])
            except ValueError:
                return None
            return {"-eq": x == y, "-ne": x != y, "-gt": x > y,
                    "-lt": x < y, "-ge": x >= y, "-le": x <= y}[a[1]]
        return None

    def _cmd_true(self, argv):
        return True, ""

    def _cmd_false(self, argv):
        self.status = 1
        return True, ""

    def _cmd_sudo(self, argv):
        """`sudo -l` as Ubuntu 20.04 prints it for an account with full rights."""
        if argv[1:] != ["-l"]:
            return False, None
        host, user = self.hostname, self.username
        return True, (f"Matching Defaults entries for {user} on {host}:\n"
                      "    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:"
                      "/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin\n\n"
                      f"User {user} may run the following commands on {host}:\n"
                      "    (ALL : ALL) ALL")

    def note_sudo(self, command: str) -> None:
        """A real sudo logs to auth.log; record it, and append if the log exists."""
        try:
            argv = shlex.split(command)
        except ValueError:
            return
        if not argv:
            return
        exe = argv[0] if "/" in argv[0] else f"/usr/bin/{argv[0]}"
        if argv[0] == "-l":
            exe, argv = "list", ["list"]
        stamp, user = self._syslog(self.reg.now_ns()), self.reg.session("user", "root")
        lines = [f"{stamp} sudo: {user:>8} : TTY={self.reg.session('tty', 'pts/0')} ; "
                 f"PWD={self.reg.cwd()} ; USER=root ; COMMAND={' '.join([exe] + argv[1:])}",
                 f"{stamp} sudo: pam_unix(sudo:session): session opened for user root by "
                 f"{user}(uid=0)",
                 f"{stamp} sudo: pam_unix(sudo:session): session closed for user root"]
        base = (self.reg.seq + 1) * 10
        self.reg.commit({Fact("event", base + i, line) for i, line in enumerate(lines)},
                        why="sudo")
        log = "/var/log/auth.log"
        old = self.inst.get("content", log)
        if old is None:
            return
        new = old + ("\n".join(lines) + "\n").encode()
        remove = {Fact(r, log, self.inst.get(r, log)) for r in ("content", "size", "mtime")
                  if self.inst.get(r, log) is not None}
        self.reg.commit({Fact("content", log, new), Fact("size", log, len(new)),
                         Fact("mtime", log, self.reg.now_ns())}, remove, why="sudo log")

    def _redirect(self, text):
        """`echo words > file` and `>>`: the usual way an attacker makes a file."""
        bare = re.sub(r"""'[^']*'|"(?:[^"\\]|\\.)*\"""", "", text)     # operators in quotes are text
        if (">" not in bare or any(c in bare for c in "|;&<(") or "$" in text
                or "`" in text or "\n" in text):
            return None
        # A redirect with no command: `>f` creates or empties f, `>>f` only creates it.
        only = re.fullmatch(r"(>>?)\s*([^\s'\"]+)", text.strip())
        if only:
            if only.group(1) == ">>" and self._kind(self._resolve(only.group(2))) is not None:
                return True, ""              # opened for append, nothing written
            tokens = ["echo", "-n", only.group(1), only.group(2)]
        else:
            try:
                tokens = shlex.split(text)
            except ValueError:
                return None
        if len(tokens) < 3 or tokens[0] not in ("echo", "cat") or tokens[-2] not in (">", ">>"):
            return None
        op, arg, words = tokens[-2], tokens[-1], tokens[1:-2]
        newline = True
        if tokens[0] == "cat":               # `cat src > dst` is a copy of what the register holds
            if len(words) != 1 or words[0].startswith("-"):
                return None
            ok, text = self._cmd_cat(["cat", words[0]])
            if not ok or text.startswith("cat: "):
                return None
            data = text.encode() + (b"\n" if text else b"")
        else:
            if ">" in "".join(words) or any(w.startswith("-") and w != "-n" for w in words[:1]):
                return None
            newline = not (words and words[0] == "-n")
            data = (" ".join(words[1:] if not newline else words) + ("\n" if newline else "")).encode()
        piece = data                         # what this command writes, before any append
        path = self._resolve(arg)
        if self.username != "root" and not self._may_write(path):
            return True, f"bash: {arg}: Permission denied"
        if path == "/dev/null":
            return True, ""                  # the kernel throws the bytes away
        if self._virtual(path):
            return None
        real = self._target(path) if self._kind(path) else None
        if real is not None and self._kind(real) == "dir":
            return True, f"bash: {arg}: Is a directory"
        if real is not None:
            old = self.inst.get("content", real)
            if old is None:
                return None
            data = old + data if op == ">>" else data
            self.reg.ensure_meta(real)
            now = self.reg.now_ns()
            add = {Fact("content", real, data), Fact("size", real, len(data))}
            remove = {Fact("content", real, old), Fact("size", real, len(old))}
            for rel in ("mtime", "ctime"):
                if self.inst.get(rel, real) is not None:
                    remove.add(Fact(rel, real, self.inst.get(rel, real)))
                add.add(Fact(rel, real, now))
            if not self.reg.commit(add, remove, why=f"write {arg}"):
                return None
            self._replay(self._echo_cmd(piece, newline, op, real))
            self.changed = True
            return True, ""
        if self._kind(path) is not None:
            return None                      # dangling link: Cowrie decides
        state, parent = self._parent(path)
        if state == "unknown":
            return None
        if state != "dir":
            return True, f"bash: {arg}: " + ("Not a directory" if state == "notdir"
                                              else "No such file or directory")
        add, remove = self._fresh(path, "file", 0o644, content=data), set()
        self._bump(parent, add, remove)
        if not self.reg.commit(add, remove, why=f"write {arg}"):
            return None
        self._replay(self._echo_cmd(piece, newline, op, path))
        self.changed = True
        return True, ""

    @staticmethod
    def _echo_cmd(piece: bytes, newline: bool, op: str, path: str) -> str:
        text = piece.decode("utf-8", "replace")
        text = text[:-1] if newline and text.endswith("\n") else text
        return f"echo {'' if newline else '-n '}{shlex.quote(text)} {op} {shlex.quote(path)}"
