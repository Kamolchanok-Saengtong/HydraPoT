"""
shell/commands/rules/file_edit.py -- Changing files: mkdir, touch, rm, cp, mv, ln, chmod, chattr, tar.

A mixin of RuleCore (shell/commands/rulecore.py): `self` is the RuleCore, so
every helper and the session state it holds are available here.
"""
import base64
import gzip
import io
import posixpath
import re
import shlex
import tarfile
from datetime import datetime, timezone

from shell.state.world import Fact
from shell.commands.rules.common import _NON_PATH_RELS, _apply_mode


class FileEditRules:

    def _cmd_chmod(self, argv):
        if len(argv) != 3 or argv[1].startswith("-"):
            return False, None
        spec, arg = argv[1], argv[2]
        path = self._resolve(arg)
        if self._missing(path):
            return True, f"chmod: cannot access '{arg}': No such file or directory"
        real = self._target(path)
        if real is None or self._kind(real) is None or self.inst.get("mode", real) is None:
            return False, None
        old = self.inst.get("mode", real)
        new = _apply_mode(spec, old, self._kind(real) == "dir")
        if new is None:
            return False, None
        if new != old:
            now = self.reg.now_ns()
            remove = {Fact("mode", real, old)}
            if self.inst.get("ctime", real) is not None:
                remove.add(Fact("ctime", real, self.inst.get("ctime", real)))
            self.reg.commit({Fact("mode", real, new), Fact("ctime", real, now)},
                            remove, why=f"chmod {spec} {arg}")
            self._replay(f"chmod {spec} {shlex.quote(real)}")
            self.changed = True
        return True, ""

    def _cmd_chattr(self, argv):
        """Attacker scripts run `chattr -i -a` before editing a file; it is silent when it works."""
        words = argv[1:]
        modes = [w for w in words if w[:1] in "+-=" and len(w) > 1 and not w.startswith("-v")]
        files = [w for w in words if w[:1] not in "+-="]
        letters = set("".join(m[1:] for m in modes))
        if not modes or not files or letters - set("RVfpacdeijstuADSTCF"):
            return False, None              # usage text and odd forms are left to others
        errors = []
        for arg in files:
            path = self._resolve(arg)
            if self._kind(path) is None:
                if not self._missing(path):
                    return False, None
                errors.append(f"chattr: No such file or directory while trying to stat {arg}")
        self.status = 1 if errors else 0
        return True, "\n".join(errors)

    # ── links ──────────────────────────────────────────────────────────────

    def _cmd_ln(self, argv):
        flags = "".join(a[1:] for a in argv[1:] if a.startswith("-"))
        args = [a for a in argv[1:] if not a.startswith("-")]
        if flags not in ("s", "sf") or len(args) != 2:
            return False, None
        target, link = args
        path = self._resolve(link)
        if self._kind(path) == "dir":
            path = posixpath.join(path, posixpath.basename(target))
        if self._kind(path) is not None:
            if "f" not in flags:
                return True, f"ln: failed to create symbolic link '{link}': File exists"
            self.reg.delete_record(path)
        now = self.reg.now_ns()
        facts = {Fact("kind", path, "symlink"), Fact("target", path, target),
                 Fact("mode", path, 0o777), Fact("listed", path),
                 Fact("size", path, len(target)),
                 Fact("inode", path, self.reg.new_inode(path))}
        facts |= {Fact(rel, path, now) for rel in ("mtime", "atime", "ctime")}
        if not self.reg.commit(facts, why=f"ln -s {target} {link}"):
            return False, None
        self.changed = True
        return True, ""

    def _fresh(self, path, kind, mode, content=b"", target=None, inode=None,
               stamp=None, used=None):
        """Facts for a new path owned by the attacker's account."""
        now = stamp or self.reg.now_ns()
        ino = inode or self.reg.new_inode(path)
        while used is not None and ino in used:
            ino += 1
        if used is not None:
            used.add(ino)
        group = "root" if self.username == "root" else self.username
        facts = {Fact("kind", path, kind), Fact("mode", path, mode),
                 Fact("owner", path, self.username), Fact("group", path, group),
                 Fact("inode", path, ino), Fact("listed", path)}
        facts |= {Fact(rel, path, now) for rel in ("mtime", "atime", "ctime")}
        if kind == "dir":
            facts.add(Fact("sealed", path))
        elif kind == "symlink":
            facts |= {Fact("target", path, target), Fact("size", path, len(target))}
        else:
            facts |= {Fact("content", path, content), Fact("size", path, len(content))}
        return facts

    def _bump(self, directory, add, remove):
        """A directory's mtime/ctime move when an entry is added or removed."""
        self.reg.ensure_meta(directory)
        now = self.reg.now_ns()
        for rel in ("mtime", "ctime"):
            old = self.inst.get(rel, directory)
            if old is not None:
                remove.add(Fact(rel, directory, old))
            add.add(Fact(rel, directory, now))

    def _flags(self, argv, allowed):
        flags = "".join(a[1:] for a in argv[1:] if a.startswith("-") and a != "--")
        args = [a for a in argv[1:] if a == "--" or not a.startswith("-")]
        args = [a for a in args if a != "--"]
        if set(flags) - set(allowed) or any(c in a for a in args for c in "*?[{$"):
            return None, None
        return flags, args

    def _cmd_mkdir(self, argv):
        flags, args = self._flags(argv, "p")
        if flags is None or not args:
            return False, None
        paths = [self._resolve(a) for a in args]
        if self._virtual(*paths):
            return False, None
        plans = []
        for arg, path in zip(args, paths):
            if self._kind(path) is not None:
                plans.append(("exists", arg, path, []))
                continue
            chain, cur = [], path
            while True:
                state, real = self._parent(cur)
                chain.append(cur)
                if state == "dir":
                    break
                if state in ("missing", "unknown") and "p" in flags:
                    cur = posixpath.dirname(cur)
                    if self._kind(cur) is not None or cur == "/":
                        break
                    continue
                break
            state, real = self._parent(chain[-1])
            if state == "unknown" or (state == "missing" and len(args) > 1):
                return False, None
            plans.append((state, arg, path, chain[::-1]))
        errors = []
        for state, arg, path, chain in plans:
            if state == "exists":
                if "p" not in flags:
                    errors.append(f"mkdir: cannot create directory '{arg}': File exists")
                continue
            if state == "notdir":
                errors.append(f"mkdir: cannot create directory '{arg}': Not a directory")
                continue
            if state == "missing" and "p" not in flags:
                errors.append(f"mkdir: cannot create directory '{arg}': No such file or directory")
                continue
            add, remove, used = set(), set(), set()
            top = posixpath.dirname(chain[0]) or "/"
            for d in chain:
                add |= self._fresh(d, "dir", 0o755, used=used)
            self._bump(self._target(top) or top, add, remove)
            if not self.reg.commit(add, remove, why=f"mkdir {arg}"):
                return False, None
            self._replay(*[f"mkdir {shlex.quote(d)}" for d in chain])
            self.changed = True
        return True, "\n".join(errors)

    # GNU date -d forms an attacker uses to back-date a dropped file; any other
    # spelling is declined to the old path rather than guessed.
    _TOUCH_DATE = ("%Y-%m-%d", "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S",
                   "%Y-%m-%d %H:%M:%S.%f", "%Y%m%d")

    def _touch_opts(self, argv):
        """(flags, when, files) from touch's command line, or None to decline.

        when: ("d", text), ("t", stamp), ("r", path) or None (now)."""
        flags, when, files, i = set(), None, [], 1
        while i < len(argv):
            a = argv[i]
            if a == "--":
                files += argv[i + 1:]
                break
            if a.startswith("--"):
                name, eq, val = a[2:].partition("=")
                key = {"date": "d", "reference": "r"}.get(name)
                if key:
                    if not eq:
                        i += 1
                        if i >= len(argv):
                            return None
                        val = argv[i]
                    when = (key, val)
                elif name in ("no-create", "time") or not name:
                    if name != "no-create":
                        return None
                    flags.add("c")
                else:
                    return None
            elif a.startswith("-") and len(a) > 1:
                for j, ch in enumerate(a[1:], 1):
                    if ch in "acm":
                        flags.add(ch)
                    elif ch in "dtr":
                        val = a[j + 1:]
                        if not val:
                            i += 1
                            if i >= len(argv):
                                return None
                            val = argv[i]
                        when = (ch, val)
                        break
                    else:
                        return None
            else:
                files.append(a)
            i += 1
        return flags, when, files

    def _touch_time(self, when):
        """(atime_ns, mtime_ns) for -d/-t/-r, (None, error) when bash would refuse, or
        False to decline a form we do not parse."""
        kind, val = when
        if kind == "r":
            ref = self._resolve(val)
            real = self._target(ref) if self._kind(ref) else None
            if real is None:
                if self._kind(ref) is None and self._parent(ref)[0] == "unknown":
                    return False
                return None, f"touch: failed to get attributes of '{val}': No such file or directory"
            self.reg.ensure_meta(real)
            at, mt = self.inst.get("atime", real), self.inst.get("mtime", real)
            return (at, mt) if at is not None and mt is not None else False
        if kind == "t":
            m = re.fullmatch(r"(\d{2}|\d{4})?(\d{8})(?:\.(\d{2}))?", val)
            if not m:
                return None, f"touch: invalid date format '{val}'"
            year = m.group(1)
            if year is None:
                year = str(datetime.fromtimestamp(self.reg.now_ns() / 1e9, tz=timezone.utc).year)
            elif len(year) == 2:
                year = ("19" if int(year) >= 69 else "20") + year
            try:
                dt = datetime.strptime(year + m.group(2) + (m.group(3) or "00"), "%Y%m%d%H%M%S")
            except ValueError:
                return None, f"touch: invalid date format '{val}'"
        else:
            text = val.strip()
            if text.startswith("@") and re.fullmatch(r"@-?\d+", text):
                ns = int(text[1:]) * 1_000_000_000
                return ns, ns
            for fmt in self._TOUCH_DATE:
                try:
                    dt = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
            else:
                return False
        ns = int(dt.replace(tzinfo=timezone.utc).timestamp()) * 1_000_000_000 + dt.microsecond * 1000
        return ns, ns

    def _cmd_touch(self, argv):
        opts = self._touch_opts(argv)
        if opts is None:
            return False, None
        flags, when, args = opts
        if not args:
            return False, None
        if self._virtual(*[self._resolve(a) for a in args]):
            return False, None
        times = None
        if when is not None:
            times = self._touch_time(when)
            if times is False:
                return False, None
            if times[0] is None:              # bash refuses before touching any file
                self.status = 1
                return True, times[1]
        # -a or -m alone sets that one time; neither means both
        which = [r for r, f in (("atime", "a"), ("mtime", "m")) if f in flags] or ["atime", "mtime"]
        errors = []
        for arg in args:
            path = self._resolve(arg)
            real = self._target(path) if self._kind(path) else None
            if real is not None:
                self.reg.ensure_meta(real)
                self._set_touch_times(real, which, times, arg)
                self._replay(f"touch {shlex.quote(real)}")
                self.changed = True
                continue
            if self._kind(path) is not None:
                return False, None            # dangling link: Cowrie decides
            state, parent = self._parent(path)
            if state == "unknown":
                return False, None
            if state != "dir":
                if "c" not in flags:
                    errors.append(f"touch: cannot touch '{arg}': "
                                  + ("Not a directory" if state == "notdir"
                                     else "No such file or directory"))
                continue
            if "c" in flags:
                continue
            add, remove = self._fresh(path, "file", 0o644), set()
            self._bump(parent, add, remove)
            if not self.reg.commit(add, remove, why=f"touch {arg}"):
                return False, None
            if times is not None:
                self._set_touch_times(path, ["atime", "mtime"], times, arg)
            self._replay(f"touch {shlex.quote(path)}")
            self.changed = True
        if errors:
            self.status = 1
        return True, "\n".join(errors)

    def _set_touch_times(self, real, which, times, arg):
        """atime/mtime to `times` (now when None); ctime is always now, as the kernel sets it."""
        now, add, remove = self.reg.now_ns(), set(), set()
        values = {"atime": times[0] if times else now, "mtime": times[1] if times else now,
                  "ctime": now}
        for rel in which + ["ctime"]:
            old = self.inst.get(rel, real)
            if old is not None:
                remove.add(Fact(rel, real, old))
            add.add(Fact(rel, real, values[rel]))
        self.reg.commit(add, remove, why=f"touch {arg}")

    def _tree(self, path):
        """Every path at or under `path`, parents first."""
        out, stack = [], [path]
        while stack:
            cur = stack.pop(0)
            out.append(cur)
            if self._kind(cur) == "dir":
                stack = [posixpath.join(cur, n) for n in self._children(cur)] + stack
        return out

    def _cmd_rm(self, argv):
        flags, args = self._flags(argv, "rRf")
        if flags is None or not args:
            return False, None
        recursive, force = bool(set(flags) & set("rR")), "f" in flags
        paths = [self._resolve(a) for a in args]
        if self._virtual(*paths):
            return False, None
        dots = [a for a in args if a.rstrip("/").rsplit("/", 1)[-1] in (".", "..")]
        if dots:
            return True, "\n".join(
                (f"rm: refusing to remove '.' or '..' directory: skipping '{a}'" if recursive
                 else f"rm: cannot remove '{a}': Is a directory") for a in dots)
        for path in paths:
            if path == "/" or (self._kind(path) is None and not self._missing(path)):
                return False, None
        errors = []
        for arg, path in zip(args, paths):
            if self._kind(path) is None:
                if not force:
                    errors.append(f"rm: cannot remove '{arg}': No such file or directory")
                continue
            if self._kind(path) == "dir" and not recursive:
                errors.append(f"rm: cannot remove '{arg}': Is a directory")
                continue
            state, parent = self._parent(path)
            if state != "dir":
                return False, None
            # removing the attacker's own cwd or an ancestor is left to Cowrie
            cwd = self.reg.cwd() or "/"
            if cwd == path or cwd.startswith(path.rstrip("/") + "/"):
                return False, None
            add, remove = {Fact("absent", path)}, set()
            self._bump(parent, add, remove)
            gone = {f for f in self.inst.facts() if isinstance(f.key, str)
                    and f.rel not in _NON_PATH_RELS
                    and (f.key == path or f.key.startswith(path.rstrip("/") + "/"))}
            if not self.reg.commit(add, remove | gone, why=f"rm {arg}"):
                return False, None
            self._replay(f"rm -rf {shlex.quote(path)}")
            self.changed = True
        return True, "\n".join(errors)

    def _clone_facts(self, src, dst, keep_inode, stamp):
        """Facts for dst as a copy (or rename) of the subtree at src."""
        add, used = set(), set()
        for old in self._tree(src):
            new = dst + old[len(src):]
            kind = self._kind(old)
            mode = self.inst.get("mode", old)
            if kind == "symlink":
                f = self._fresh(new, "symlink", mode, target=self.inst.get("target", old),
                                inode=self.inst.get("inode", old) if keep_inode else None,
                                stamp=stamp, used=used)
            elif kind == "dir":
                f = self._fresh(new, "dir", mode, inode=self.inst.get("inode", old)
                                if keep_inode else None, stamp=stamp, used=used)
            else:
                data = self.inst.get("content", old)
                if data is None:
                    return None
                f = self._fresh(new, "file", mode, content=data,
                                inode=self.inst.get("inode", old) if keep_inode else None,
                                stamp=stamp, used=used)
            if keep_inode:          # a rename keeps owner and times
                for rel in ("owner", "group", "mtime", "atime"):
                    v = self.inst.get(rel, old)
                    if v is not None:
                        f = {x for x in f if x.rel != rel} | {Fact(rel, new, v)}
            add |= f
        return add

    def _cmd_cp(self, argv):
        return self._transfer(argv, "cp")

    def _cmd_mv(self, argv):
        return self._transfer(argv, "mv")

    def _transfer(self, argv, tool):
        """cp and mv: same operand rules and messages as GNU coreutils."""
        flags, args = self._flags(argv, "rRf" if tool == "cp" else "f")
        if flags is None:
            return False, None
        hint = f"Try '{tool} --help' for more information."
        if not args:
            return True, f"{tool}: missing file operand\n{hint}"
        if len(args) == 1:
            return True, f"{tool}: missing destination file operand after '{args[0]}'\n{hint}"
        *sources, dst_arg = args
        dst = self._resolve(dst_arg)
        dreal = self._target(dst) if self._kind(dst) else None
        dst_is_dir = dreal is not None and self._kind(dreal) == "dir"
        if len(sources) > 1 and not dst_is_dir:
            return True, f"{tool}: target '{dst_arg}' is not a directory"
        recursive = bool(set(flags) & set("rR"))

        plans, errors = [], []
        for src_arg in sources:
            src = self._resolve(src_arg)
            if self._kind(src) is None:
                if not self._missing(src):
                    return False, None
                errors.append(f"{tool}: cannot stat '{src_arg}': No such file or directory")
                continue
            real = self._target(src) if tool == "cp" else src       # mv moves the link itself
            if real is None:
                return False, None
            skind = self._kind(real)
            base = posixpath.basename(src_arg.rstrip("/"))
            final = posixpath.join(dreal if dst_is_dir else dst, base) if dst_is_dir else dst
            shown = posixpath.join(dst_arg, base) if dst_is_dir else dst_arg
            if self._virtual(real, final):
                return False, None
            if tool == "cp" and skind == "dir" and not recursive:
                errors.append(f"cp: -r not specified; omitting directory '{src_arg}'")
                continue
            if final == real:
                errors.append(f"{tool}: '{src_arg}' and '{shown}' are the same file")
                continue
            if skind == "dir" and final.startswith(real.rstrip("/") + "/"):
                state, par = self._parent(final)
                if tool == "cp" and state == "dir" and self._kind(final) is None:
                    # cp makes the empty destination before it notices the loop
                    made, gone = self._fresh(final, "dir", 0o755), set()
                    self._bump(par, made, gone)
                    if self.reg.commit(made, gone, why=f"cp {src_arg} {dst_arg}"):
                        self._replay(f"mkdir {shlex.quote(final)}")
                        self.changed = True
                errors.append(f"cp: cannot copy a directory, '{src_arg}', into itself, '{shown}'"
                              if tool == "cp" else
                              f"mv: cannot move '{src_arg}' to a subdirectory of itself, '{shown}'")
                continue
            fstate, fparent = self._parent(final)
            if fstate == "unknown":
                return False, None
            if fstate != "dir":
                what = "directory" if skind == "dir" else "regular file"
                reason = "Not a directory" if fstate == "notdir" else "No such file or directory"
                errors.append(f"cp: cannot create {what} '{shown}': {reason}" if tool == "cp"
                              else f"mv: cannot move '{src_arg}' to '{shown}': {reason}")
                continue
            fkind = self._kind(final)
            if fkind == "dir" and skind != "dir":
                errors.append(f"{tool}: cannot overwrite directory '{shown}' with non-directory")
                continue
            if fkind is not None and fkind != "dir" and skind == "dir":
                errors.append(f"{tool}: cannot overwrite non-directory '{shown}' with "
                              f"directory '{src_arg}'")
                continue
            if tool == "mv" and fkind == "dir" and self._children(final):
                errors.append(f"mv: cannot move '{src_arg}' to '{shown}': Directory not empty")
                continue
            plans.append((src_arg, src, real, final, fparent))

        for src_arg, src, real, final, fparent in plans:
            stamp = self.reg.now_ns()
            add = self._clone_facts(real, final, tool == "mv", stamp)
            if add is None:
                return False, None
            remove = {f for f in self.inst.facts() if isinstance(f.key, str)
                      and f.rel not in _NON_PATH_RELS
                      and (f.key == final or f.key.startswith(final.rstrip("/") + "/"))}
            parents = {fparent}
            if tool == "mv":
                add.add(Fact("absent", src))
                remove |= {f for f in self.inst.facts() if isinstance(f.key, str)
                           and f.rel not in _NON_PATH_RELS
                           and (f.key == src or f.key.startswith(src.rstrip("/") + "/"))}
                parents.add(self._parent(src)[1] or posixpath.dirname(src))
            for d in parents:
                self._bump(d, add, remove)
            if not self.reg.commit(add, remove, why=f"{tool} {src_arg} {dst_arg}"):
                return False, None
            self._replay(f"{tool} {'-r ' if tool == 'cp' else ''}{shlex.quote(src if tool == 'mv' else real)} "
                         f"{shlex.quote(dst)}")
            self.changed = True
        return True, "\n".join(errors)

    # ── tar ────────────────────────────────────────────────────────────────

    _TAR_MAX = 300

    def _put_file(self, path, data, mode=0o644, mtime_ns=None, owner=None, group=None):
        """Create or overwrite a file with these bytes. False when its folder is unknown."""
        state, parent = self._parent(path)
        if state != "dir":
            return False
        add, remove = set(), set()
        old = self._kind(path)
        stamp = self.reg.now_ns()
        if old == "file":
            self.reg.ensure_meta(path)
            remove = {Fact(r, path, self.inst.get(r, path))
                      for r in ("content", "size", "mtime", "ctime", "mode")
                      if self.inst.get(r, path) is not None}
            add = {Fact("content", path, data), Fact("size", path, len(data)),
                   Fact("mode", path, mode), Fact("mtime", path, mtime_ns or stamp),
                   Fact("ctime", path, stamp)}
        elif old is None:
            add = self._fresh(path, "file", mode, content=data, stamp=mtime_ns or stamp)
            add = {f for f in add if f.rel != "ctime"} | {Fact("ctime", path, stamp)}
            if owner:
                add = {f for f in add if f.rel not in ("owner", "group")} | {
                    Fact("owner", path, owner), Fact("group", path, group or owner)}
            self._bump(parent, add, remove)
        else:
            return False
        return self.reg.commit(add, remove, why=f"write {path}")

    def _sync_bytes(self, path, data):
        b64 = base64.b64encode(data).decode()
        if len(b64) < 4000:
            self._replay(f"echo '{b64}' | base64 -d > {shlex.quote(path)}")
        else:
            self._replay(f"touch {shlex.quote(path)}")

    def _cmd_tar(self, argv):
        args = argv[1:]
        letters = args[0].lstrip("-") if args and not args[0].startswith("--") else ""
        if not re.fullmatch(r"[cxtzvf]+", letters) or "f" not in letters:
            return False, None
        modes = [m for m in "cxt" if m in letters]
        if len(modes) != 1 or ("t" in letters and "v" in letters):
            return False, None
        mode, gz, verbose = modes[0], "z" in letters, "v" in letters
        rest, dest, opts, i = args[1:], None, [], 0
        while i < len(rest):
            if rest[i] == "-C" and i + 1 < len(rest):
                dest, i = rest[i + 1], i + 2
            elif rest[i].startswith("-"):
                return False, None
            else:
                opts.append(rest[i])
                i += 1
        if not opts:
            return False, None
        archive_arg, operands = opts[0], opts[1:]
        archive = self._resolve(archive_arg)
        if self._virtual(archive):
            return False, None
        if mode == "c":
            return self._tar_create(archive_arg, archive, operands, gz, verbose)
        return self._tar_read(mode, archive_arg, archive, dest, verbose)

    def _tar_create(self, archive_arg, archive, operands, gz, verbose):
        if not operands:
            self.status = 2
            return True, ("tar: Cowardly refusing to create an empty archive\n"
                          "Try 'tar --help' or 'tar --usage' for more information.")
        members, errors, warned, names = [], [], False, []
        for op in operands:
            root = self._resolve(op)
            if self._kind(root) is None:
                if not self._missing(root):
                    return False, None
                errors.append(f"tar: {op}: Cannot stat: No such file or directory")
                continue
            warned = warned or op.startswith("/")
            base = op.lstrip("/").rstrip("/") or "."
            for q in self._tree(root):
                if q == archive:
                    errors.append(f"tar: {archive_arg}: file is the archive; not dumped")
                    continue
                self.reg.ensure_meta(q)
                kind = self._kind(q)
                data = self.inst.get("content", q) if kind == "file" else b""
                if data is None or len(members) >= self._TAR_MAX:
                    return False, None             # bytes we do not hold: not ours to archive
                members.append((base + q[len(root):], q, kind, data))
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
            for name, q, kind, data in members:
                info = tarfile.TarInfo(name + ("/" if kind == "dir" else ""))
                info.mode = (self.inst.get("mode", q) or 0o644) & 0o7777
                info.mtime = int((self.inst.get("mtime", q) or 0) / 1e9)
                owner, group = self.inst.get("owner", q) or "root", self.inst.get("group", q) or "root"
                info.uname, info.gname = owner, group
                info.uid, info.gid = self._uid(owner), self._gid(group)
                if kind == "dir":
                    info.type = tarfile.DIRTYPE
                elif kind == "symlink":
                    info.type, info.linkname = tarfile.SYMTYPE, self.inst.get("target", q) or ""
                else:
                    info.size = len(data)
                tf.addfile(info, io.BytesIO(data) if kind == "file" else None)
                names.append(info.name)
        data = buf.getvalue()
        if gz:
            data = bytearray(gzip.compress(data, compresslevel=6, mtime=self.reg.now_ns() // 10**9))
            data[9] = 3                                      # gzip's OS byte: Unix
            data = bytes(data)
        if not self._put_file(archive, data):
            state, _ = self._parent(archive)
            if state == "unknown" or self._kind(archive) not in (None, "file"):
                return False, None
            self.status = 2
            return True, (f"tar: {archive_arg}: Cannot open: "
                          + ("Not a directory" if state == "notdir" else "No such file or directory")
                          + "\ntar: Error is not recoverable: exiting now")
        self._sync_bytes(archive, data)
        self.changed = True
        lines = (["tar: Removing leading `/' from member names"] if warned else [])
        lines += names if verbose else []
        lines += errors + (["tar: Exiting with failure status due to previous errors"] if errors else [])
        self.status = 2 if errors else 0
        return True, "\n".join(lines)

    def _tar_read(self, mode, archive_arg, archive, dest, verbose):
        if self._kind(archive) is None:
            if not self._missing(archive):
                return False, None
            self.status = 2
            return True, (f"tar: {archive_arg}: Cannot open: No such file or directory\n"
                          "tar: Error is not recoverable: exiting now")
        data = self.inst.get("content", self._target(archive) or archive)
        if data is None:
            return False, None
        try:
            tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
            members = tf.getmembers()
        except (tarfile.TarError, OSError, EOFError):
            return False, None
        if len(members) > self._TAR_MAX:
            return False, None
        listing = [m.name + ("/" if m.isdir() and not m.name.endswith("/") else "") for m in members]
        if mode == "t":
            return True, "\n".join(listing)
        root = self._resolve(dest) if dest else self.reg.cwd()
        if self._virtual(root) or self._kind(root) != "dir":
            return False, None
        for m in members:
            path = posixpath.normpath(posixpath.join(root, m.name.lstrip("/")))
            if m.isdir():
                if self._kind(path) is None:
                    handled, _ = self._cmd_mkdir(["mkdir", "-p", path])
                    if not handled:
                        return False, None
            elif m.isfile():
                folder = posixpath.dirname(path)
                if self._kind(folder) is None:
                    self._cmd_mkdir(["mkdir", "-p", folder])
                body = tf.extractfile(m).read()
                if not self._put_file(path, body, m.mode & 0o7777, int(m.mtime) * 10**9,
                                      m.uname or "root", m.gname or m.uname or "root"):
                    return False, None
                self._sync_bytes(path, body)
        self.changed = True
        return True, "\n".join(listing) if verbose else ""
