"""
shell/commands/rules/file_info.py -- Reading files and their metadata: ls, stat, cat, head, tail, grep, find, wc, du, checksums.

A mixin of RuleCore (shell/commands/rulecore.py): `self` is the RuleCore, so
every helper and the session state it holds are available here.
"""
import fnmatch
import math
import posixpath
import re
from datetime import datetime, timezone

from shell.commands.rules.common import _LS_FLAGS, _human


class FileInfoRules:

    # ── metadata ───────────────────────────────────────────────────────────

    def _size(self, path) -> int:
        kind = self._kind(path)
        if kind == "dir":
            return 4096
        if kind == "symlink":
            return len(self.inst.get("target", path) or "")
        if self.inst.get("content", path) is None and self.inst.get("psize", path) is not None:
            return self.inst.get("psize", path)
        return len(self.inst.get("content", path) or b"")

    def _blocks_1k(self, path) -> int:
        kind = self._kind(path)
        if kind == "dir":
            return 4
        if kind == "symlink":
            return 0
        return math.ceil(self._size(path) / 4096) * 4

    def _links(self, path) -> int:
        if self._kind(path) != "dir":
            return 1
        prefix = path.rstrip("/") + "/"
        subdirs = sum(1 for p in self.inst.keys("kind") if p.startswith(prefix)
                      and "/" not in p[len(prefix):] and self._kind(p) == "dir")
        return 2 + subdirs

    def _perms(self, path) -> str:
        from shell.state.register import mode_to_perms
        kind = self._kind(path)
        mode = 0o777 if kind == "symlink" else self.inst.get("mode", path)
        return mode_to_perms(kind, mode if mode is not None else 0o644)

    def _owner(self, path):
        owner = self.inst.get("owner", path) or "root"
        return owner, self.inst.get("group", path) or owner

    def _uid(self, name) -> int:
        if name in self.users():
            return int(self.users()[name].get("uid", 0))
        return self._design_id(name, "users")

    def _gid(self, name) -> int:
        if name in self.users():
            return int(self.users()[name].get("gid", 0))
        return self._design_id(name, "groups")

    def _design_id(self, name, table) -> int:
        """Accounts only the filesystem design's /etc/passwd or /etc/group names."""
        names = getattr(self.materializer, table, None) or {}
        return next((i for i, n in names.items() if n == name), 0)

    def _when(self, path, rel="mtime") -> datetime:
        self.reg.ensure_meta(path)
        ns = self.inst.get(rel, path)
        return datetime.fromtimestamp(ns / 1e9, tz=timezone.utc)

    def _stat_time(self, path, rel) -> str:
        self.reg.ensure_meta(path)
        ns = self.inst.get(rel, path)
        dt = datetime.fromtimestamp(ns // 1_000_000_000, tz=timezone.utc)
        return f"{dt:%Y-%m-%d %H:%M:%S}.{ns % 1_000_000_000:09d} +0000"

    def _ls_date(self, path) -> str:
        dt = self._when(path)
        now = datetime.fromtimestamp(self.reg.now_ns() / 1e9, tz=timezone.utc)
        recent = abs((now - dt).days) < 182
        tail = f"{dt:%H:%M}" if recent else f" {dt:%Y}"
        return f"{dt:%b} {dt.day:>2} {tail}"

    # ── ls ─────────────────────────────────────────────────────────────────

    def _cmd_ls(self, argv):
        flags = "".join(a[1:] for a in argv[1:] if a.startswith("-"))
        args = [a for a in argv[1:] if not a.startswith("-")]
        if set(flags) - _LS_FLAGS:
            return False, None
        long, show_all = "l" in flags, "a" in flags or "A" in flags
        errors, files, dirs = [], [], []
        order = lambda item: item[0].lower().lstrip(".")
        for arg in args or ["."]:
            path = self._resolve(arg if args else self.reg.cwd())
            if self._missing(path):
                errors.append(f"ls: cannot access '{arg}': No such file or directory")
            elif not self._owned(path):
                return False, None
            elif self._kind(path) == "dir" and "d" not in flags:
                dirs.append((arg, path))
            else:
                files.append((arg, path))
        join = "\n" if "1" in flags else "  "
        blocks = []
        if files:
            files.sort(key=order)
            blocks.append(self._long(files) if long else join.join(a for a, _ in files))
        for arg, path in sorted(dirs, key=order):
            body = self._ls_dir(path, flags, long, show_all)
            blocks.append(body if len(args) <= 1 else f"{arg}:" + (f"\n{body}" if body else ""))
        text = "\n\n".join(blocks)
        if errors:
            self.status = 2                  # ls: 2 is "serious trouble", a missing operand
        return True, "\n".join(errors + ([text] if text else []))

    def _ls_dir(self, path, flags, long, show_all) -> str:
        entries = [(n, posixpath.join(path, n)) for n in self._children(path)
                   if show_all or not n.startswith(".")]
        if "a" in flags:
            entries = [(".", path), ("..", posixpath.dirname(path) or "/")] + entries
        if not long:
            return ("\n" if "1" in flags else "  ").join(name for name, _ in entries)
        total = sum(self._blocks_1k(p) for _, p in entries)
        body = self._long(entries)
        return f"total {total}" + (f"\n{body}" if body else "")

    def _long(self, entries) -> str:
        rows = []
        for name, path in entries:
            owner, group = self._owner(path)
            label = name
            if self._kind(path) == "symlink":
                label += f" -> {self.inst.get('target', path)}"
            rows.append((self._perms(path), str(self._links(path)), owner, group,
                         str(self._size(path)), self._ls_date(path), label))
        if not rows:
            return ""
        widths = [max(len(r[i]) for r in rows) for i in range(5)]
        return "\n".join(
            f"{r[0]} {r[1]:>{widths[1]}} {r[2]:<{widths[2]}} {r[3]:<{widths[3]}} "
            f"{r[4]:>{widths[4]}} {r[5]} {r[6]}" for r in rows)

    # ── stat / wc / du / cat ───────────────────────────────────────────────

    def _cmd_stat(self, argv):
        args = [a for a in argv[1:] if not a.startswith("-")]
        if len(args) != 1 or len(argv) != 2:
            return False, None
        arg, path = args[0], self._resolve(args[0])
        if self._missing(path):
            return True, f"stat: cannot stat '{arg}': No such file or directory"
        if not self._owned(path):
            return False, None
        self.reg.ensure_meta(path)
        kind, size = self._kind(path), self._size(path)
        typ = {"dir": "directory", "symlink": "symbolic link"}.get(
            kind, "regular file" if size else "regular empty file")
        blocks = {"dir": 8, "symlink": 0}.get(kind, math.ceil(size / 4096) * 8)
        title = arg + (f" -> {self.inst.get('target', path)}" if kind == "symlink" else "")
        perms = self._perms(path)
        mode = 0o777 if kind == "symlink" else self.inst.get("mode", path) or 0o644
        owner, group = self._owner(path)
        return True, "\n".join([
            f"  File: {title}",
            f"  Size: {size:<10}\tBlocks: {blocks:<10} IO Block: 4096   {typ}",
            f"Device: {self.device}\tInode: {self.inst.get('inode', path):<10}  "
            f"Links: {self._links(path)}",
            f"Access: ({mode & 0o7777:04o}/{perms})  Uid: ({self._uid(owner):>5}/{owner:>8})"
            f"   Gid: ({self._gid(group):>5}/{group:>8})",
            f"Access: {self._stat_time(path, 'atime')}",
            f"Modify: {self._stat_time(path, 'mtime')}",
            f"Change: {self._stat_time(path, 'ctime')}",
            " Birth: -",
        ])

    def _cmd_wc(self, argv):
        flags = "".join(a[1:] for a in argv[1:] if a.startswith("-"))
        args = [a for a in argv[1:] if not a.startswith("-")]
        if set(flags) - set("lwc") or len(args) != 1:
            return False, None
        arg, path = args[0], self._resolve(args[0])
        if self._missing(path):
            return True, f"wc: {arg}: No such file or directory"
        real = self._target(path)
        if real is None or self._kind(real) != "file" or not self._owned(real):
            return False, None
        data = self.inst.get("content", real)
        if data is None:          # size known, bytes not: let Cowrie answer
            return False, None
        counts = {"l": data.count(b"\n"), "w": len(data.split()), "c": len(data)}
        fields = [counts[f] for f in "lwc" if f in (flags or "lwc")]
        width = len(str(len(data))) if len(fields) > 1 else 1
        return True, " ".join(f"{n:>{width}}" for n in fields) + f" {arg}"

    def _cmd_du(self, argv):
        flags = "".join(a[1:] for a in argv[1:] if a.startswith("-"))
        args = [a for a in argv[1:] if not a.startswith("-")]
        if set(flags) - set("bsh") or len(args) != 1:
            return False, None
        arg, path = args[0], self._resolve(args[0])
        if self._missing(path):
            return True, f"du: cannot access '{arg}': No such file or directory"
        if not self._owned(path):
            return False, None
        apparent = "b" in flags

        def usage(p):
            return self._size(p) if apparent else self._blocks_1k(p)

        def fmt(n):
            return _human(n) if "h" in flags and not apparent else str(n)

        if self._kind(path) != "dir":
            return True, f"{fmt(usage(path))}\t{arg}"
        lines, totals = [], {}
        for sub in sorted(self._subtree(path), key=lambda p: -p.count("/")):
            total = usage(sub) + sum(totals.get(posixpath.join(sub, c), 0) if
                                     self._kind(posixpath.join(sub, c)) == "dir"
                                     else usage(posixpath.join(sub, c))
                                     for c in self._children(sub))
            totals[sub] = total
            if "s" not in flags or sub == path:
                shown = arg if sub == path else posixpath.join(arg, posixpath.relpath(sub, path))
                lines.append(f"{fmt(total)}\t{shown}")
        return True, "\n".join(lines)

    def _subtree(self, path):
        prefix = path.rstrip("/") + "/"
        return [path] + [p for p in self.inst.keys("kind")
                         if p.startswith(prefix) and self._kind(p) == "dir"]

    def _cmd_cat(self, argv):
        args = [a for a in argv[1:] if not a.startswith("-")]
        if len(args) != 1 or len(argv) != 2:
            return False, None
        arg, path = args[0], self._resolve(args[0])
        live = self._image_proc(path)
        if live is not None:
            return True, live.rstrip("\n")
        if self._missing(path):
            return True, f"cat: {arg}: No such file or directory"
        if self._kind(path) == "dir" and self._closed(path):
            return True, f"cat: {arg}: Is a directory"
        real = self._target(path)
        if self._kind(path) == "symlink" and real is None:
            return True, f"cat: {arg}: No such file or directory"
        if real is None or self._kind(real) != "file" or not self._owned(real):
            return False, None
        data = self.inst.get("content", real)
        if data is None and self.inst.get("psize", real) == 0:
            data = b""            # an empty file is empty, whoever else has written to the real one
        if data is None:          # size known, bytes not: let Cowrie answer
            return False, None
        if b"\x00" in data:
            return False, None
        return True, data.decode("utf-8", "replace").rstrip("\n")

    # ── reading files: head / tail / grep ──────────────────────────────────

    def _text_of(self, arg, tool):
        """(handled, lines-or-error) for a file the register holds."""
        path = self._resolve(arg)
        proc = self._image_proc(path)
        if proc is not None:
            body = proc[:-1] if proc.endswith("\n") else proc
            return True, (body.split("\n") if body else []), None
        if self._missing(path):
            return True, None, f"{tool}: cannot open '{arg}' for reading: No such file or directory"
        real = self._target(path)
        if real is None or self._kind(real) != "file" or not self._owned(real):
            return False, None, None
        data = self.inst.get("content", real)
        if data is None and self.inst.get("psize", real) == 0:
            data = b""
        if data is None:          # size known, bytes not: let Cowrie answer
            return False, None, None
        if b"\x00" in data:
            return False, None, None
        text = data.decode("utf-8", "replace")
        body = text[:-1] if text.endswith("\n") else text
        return True, (body.split("\n") if body else []), None

    def _head_tail(self, argv, tail):
        n, files, args, i = 10, [], argv[1:], 0
        while i < len(args):
            a = args[i]
            if a == "-n" and i + 1 < len(args) and args[i + 1].isdigit():
                n, i = int(args[i + 1]), i + 2
                continue
            m = re.fullmatch(r"-n?(\d+)", a)
            if m:
                n, i = int(m.group(1)), i + 1
                continue
            if a.startswith("-"):
                return False, None
            files.append(a)
            i += 1
        if len(files) != 1:
            return False, None
        handled, lines, err = self._text_of(files[0], argv[0])
        if not handled:
            return False, None
        if err:
            return True, err
        return True, "\n".join(lines[-n:] if tail and n else lines[:n])

    def _cmd_head(self, argv):
        return self._head_tail(argv, tail=False)

    def _cmd_tail(self, argv):
        return self._head_tail(argv, tail=True)

    def _cmd_grep(self, argv):
        flags, args = set(), []
        for a in argv[1:]:
            if a.startswith("-") and len(a) > 1 and not args:
                flags |= set(a[1:])
            else:
                args.append(a)
        if flags - set("ivcnFq") or len(args) != 2:
            return False, None
        pattern, arg = args
        path = self._resolve(arg)
        if self._missing(path):
            self.status = 2                  # grep: 1 is "no match", 2 an error
            return True, f"grep: {arg}: No such file or directory"
        handled, lines, _ = self._text_of(arg, "grep")
        if not handled or lines is None:
            return False, None
        if "F" in flags:
            needle = pattern.lower() if "i" in flags else pattern
            hit = lambda line: needle in (line.lower() if "i" in flags else line)
        else:
            try:
                rx = re.compile(pattern, re.I if "i" in flags else 0)
            except re.error:
                return False, None
            hit = lambda line: rx.search(line) is not None
        matched = [(i + 1, line) for i, line in enumerate(lines)
                   if hit(line) != ("v" in flags)]
        self.status = 0 if matched else 1          # grep: 1 means "no match", silently
        if "q" in flags:
            return True, ""
        if "c" in flags:
            return True, str(len(matched))
        return True, "\n".join(f"{i}:{line}" if "n" in flags else line for i, line in matched)

    # ── find ───────────────────────────────────────────────────────────────

    def _meta(self, path):
        """(kind, mode, owner) from the register, else from the filesystem design."""
        kind = self._kind(path)
        if kind is not None:
            return kind, self.inst.get("mode", path), self.inst.get("owner", path)
        node = self.materializer.profile.node(path) if self.materializer else None
        if node is None or self.inst.get("absent", path):
            return None
        who = self.materializer.users.get(node[2], str(node[2]))
        return {0: "symlink", 1: "dir", 2: "file"}.get(node[1], "file"), node[5] & 0o7777, who

    def _cmd_find(self, argv):
        args, i, roots = argv[1:], 0, []
        while i < len(args) and not args[i].startswith(("-", "(", "!")):
            roots.append(args[i])
            i += 1
        tests, maxd, mind = [], None, 0
        while i < len(args):
            t = args[i]
            if t == "-print":
                i += 1
                continue
            if t not in ("-name", "-iname", "-type", "-maxdepth", "-mindepth", "-perm",
                         "-user") or i + 1 >= len(args):
                return False, None
            v = args[i + 1]
            if t == "-maxdepth" or t == "-mindepth":
                if not v.isdigit():
                    return False, None
                maxd, mind = (int(v), mind) if t == "-maxdepth" else (maxd, int(v))
            elif t == "-type" and v not in ("f", "d", "l"):
                return False, None
            elif t == "-perm" and not re.fullmatch(r"[-/]?[0-7]{1,4}", v):
                return False, None
            else:
                tests.append((t, v))
            i += 2
        reg = {}
        for p in self.inst.keys("kind"):
            reg.setdefault(posixpath.dirname(p) or "/", set()).add(posixpath.basename(p))

        def names(directory):
            found = set(reg.get(directory, ()))
            if self.materializer:
                found |= set(self.materializer.profile.children(directory))
            return sorted((n for n in found if n and self._meta(posixpath.join(directory, n))),
                          key=lambda n: n.lower().lstrip("."))

        def matches(path, meta):
            kind, mode, owner = meta
            for t, v in tests:
                if t == "-name" and not fnmatch.fnmatchcase(posixpath.basename(path) or "/", v):
                    return False
                if t == "-iname" and not fnmatch.fnmatch(posixpath.basename(path).lower(), v.lower()):
                    return False
                if t == "-type" and {"f": "file", "d": "dir", "l": "symlink"}[v] != kind:
                    return False
                if t == "-user" and owner != v:
                    return False
                if t == "-perm":
                    want, bits = int(v.lstrip("-/"), 8), (mode or 0) & 0o7777
                    if v[0] == "-" and bits & want != want:
                        return False
                    if v[0] == "/" and not bits & want:
                        return False
                    if v[0] not in "-/" and bits != want:
                        return False
            return True

        lines = []
        for root in roots or ["."]:
            start = self._resolve(root)
            meta = self._meta(start)
            if meta is None:
                if not self._missing(start):
                    return False, None
                lines.append(f"find: '{root}': No such file or directory")
                continue
            stack = [(root, start, 0)]
            while stack:
                shown, path, depth = stack.pop()
                meta = self._meta(path)
                if depth >= mind and matches(path, meta):
                    lines.append(shown)
                if meta[0] == "dir" and (maxd is None or depth < maxd):
                    kids = names(path)
                    stack += [(posixpath.join(shown, n), posixpath.join(path, n), depth + 1)
                              for n in reversed(kids)]
        return True, "\n".join(lines)

    def _cmd_readlink(self, argv):
        flags = "".join(a[1:] for a in argv[1:] if a.startswith("-"))
        args = [a for a in argv[1:] if not a.startswith("-")]
        if set(flags) - set("f") or len(args) != 1:
            return False, None
        path = self._resolve(args[0])
        kind = self._kind(path)
        if kind is None:
            return (True, "") if self._missing(path) else (False, None)
        if "f" in flags:
            real = self._target(path)
            return (True, real) if real else (False, None)
        if kind == "symlink":
            return True, self.inst.get("target", path)
        return True, ""

    # ── hashing and the environment ────────────────────────────────────────

    def _hash(self, argv, algo):
        import hashlib
        flags, args = self._flags(argv, "")
        if flags is None or not args:
            return False, None
        lines = []
        for arg in args:
            path = self._resolve(arg)
            real = self._target(path) if self._kind(path) else None
            if real is None:
                if self._missing(path):
                    lines.append(f"{argv[0]}: {arg}: No such file or directory")
                    continue
                return False, None
            if self._kind(real) == "dir":
                lines.append(f"{argv[0]}: {arg}: Is a directory")
                continue
            data = self.inst.get("content", real)
            if data is None:
                return False, None
            lines.append(f"{hashlib.new(algo, data).hexdigest()}  {arg}")
        return True, "\n".join(lines)

    def _cmd_md5sum(self, argv):
        return self._hash(argv, "md5")

    def _cmd_sha1sum(self, argv):
        return self._hash(argv, "sha1")

    def _cmd_sha256sum(self, argv):
        return self._hash(argv, "sha256")

    def _patch_ls(self, argv, output: str) -> str:
        flags = "".join(a[1:] for a in argv[1:] if a.startswith("-"))
        args = [a for a in argv[1:] if not a.startswith("-")]
        if set(flags) - _LS_FLAGS or len(args) > 1:
            return output
        path = self._resolve(args[0] if args else self.reg.cwd())
        if self._kind(path) != "dir" or self._closed(path):
            return output
        ours = [n for n in self._children(path)
                if (self.inst.get("listed", posixpath.join(path, n))
                    or self._kind(posixpath.join(path, n)) == "symlink")
                and (not n.startswith(".") or set(flags) & {"a", "A"})]
        if "l" in flags:
            gone = {posixpath.basename(p) for p in self.inst.keys("absent")
                    if posixpath.dirname(p) == path}
            kept = [line for line in output.splitlines()
                    if line.split()[-1:] and line.split()[-1] not in gone]
            shown = {line.split()[-1] for line in kept if line.split()}
            extra = [(n, posixpath.join(path, n)) for n in ours if n not in shown]
            return "\n".join(kept + ([self._long(extra)] if extra else []))
        names = [n for n in output.split()
                 if not (n.startswith("-") and self._kind(posixpath.join(path, n)) is None)
                 and self.inst.get("absent", posixpath.join(path, n)) is None]
        for n in ours:
            if n not in names:
                names.append(n)
        names.sort(key=lambda n: n.lower().lstrip("."))
        return "  ".join(names)
