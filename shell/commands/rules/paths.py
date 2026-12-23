"""
shell/commands/rules/paths.py -- Where a path leads, who may touch it, and moving around: cd, pwd.

A mixin of RuleCore (shell/commands/rulecore.py): `self` is the RuleCore, so
every helper and the session state it holds are available here.
"""
import posixpath
import shlex

from shell.commands.rules.common import _VIRTUAL


class PathRules:

    def _tilde(self, arg: str) -> str:
        if arg == "~" or arg.startswith("~/"):
            home = (self.users().get(self.username) or {}).get("home", "/root")
            return home + arg[1:]
        return arg

    def _resolve(self, arg: str) -> str:
        path = self.fs.resolve(self._tilde(arg))
        # Copy the path in from the filesystem design before judging it
        if self.materializer:
            self.materializer.ensure(path)
        return path

    def _kind(self, path):
        return self.inst.get("kind", path)

    def _closed(self, path) -> bool:
        """A directory whose full contents are known: attacker-made, or listed by
        the filesystem design. Never the kernel's trees: their contents are not ours."""
        if self._virtual(path):
            return False
        while path:
            if self.inst.get("sealed", path) or self.inst.get("profiled", path):
                return True
            if path == "/":
                return False
            path = posixpath.dirname(path)
        return False

    def _owned(self, path) -> bool:
        kind = self._kind(path)
        if kind == "symlink":
            return True
        if kind == "file":
            return (self.inst.get("content", path) is not None
                    or self.inst.get("psize", path) is not None)
        if kind == "dir":
            return self._closed(path)
        return False

    def _missing(self, path) -> bool:
        """Known not to exist: denied before, or under a directory we fully know."""
        if self._virtual(path):
            return self.inst.get("absent", path) is not None
        parent = posixpath.dirname(path)
        while parent and parent != "/":
            if self._kind(parent) == "symlink":      # /bin/x lives under /usr/bin
                return False
            parent = posixpath.dirname(parent)
        return (self.inst.get("absent", path) is not None
                or (self._kind(path) is None and self._closed(posixpath.dirname(path))))

    def _children(self, directory):
        if self.materializer:
            self.materializer.ensure_children(directory)
        prefix = directory.rstrip("/") + "/"
        return sorted({p[len(prefix):].split("/")[0] for p in self.inst.keys("kind")
                       if p.startswith(prefix) and p != directory},
                      key=lambda n: n.lower().lstrip("."))

    def _target(self, path, depth=0):
        """Follow symlinks to the real path, or None if dangling."""
        if depth > 8:
            return None
        if self._kind(path) != "symlink":
            return path if self._kind(path) else None
        link = self.inst.get("target", path)
        nxt = posixpath.normpath(posixpath.join(posixpath.dirname(path), link))
        if self.materializer:
            self.materializer.ensure(nxt)
        return self._target(nxt, depth + 1)

    # ── who may do what: a user other than root ─────────────────────────────

    _ROOT_ONLY_FILES = ("/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/shadow-")
    _READERS = frozenset({"cat", "grep", "wc", "sort", "uniq", "md5sum", "sha1sum", "sha256sum",
                          "stat", "strings", "file", "less", "more", "cut", "awk", "sed"})

    def _protected_dir(self, path):
        """The 0700 directory (root's home, another user's home) this path is inside, or None."""
        if path == "/root" or path.startswith("/root/"):
            return "/root"
        for name, u in self.users().items():
            home = u.get("home", "")
            if (u.get("uid", 0) >= 1000 and name != self.username and home.startswith("/home/")
                    and (path == home or path.startswith(home + "/"))):
                return home
        return None

    def _denied_read(self, path) -> bool:
        return (self.username != "root"
                and (path in self._ROOT_ONLY_FILES or path.startswith("/etc/ssh/ssh_host_")
                     and not path.endswith(".pub") or self._protected_dir(path) is not None))

    def _may_write(self, path) -> bool:
        if self.username == "root":
            return True
        home = (self.users().get(self.username) or {}).get("home", "/nonexistent")
        return (path == "/dev/null" or any(path == d or path.startswith(d + "/")
                                           for d in (home, "/tmp", "/var/tmp", "/dev/shm")))

    def _permission_denied(self, argv):
        """What Linux says when this user may not touch a path, or None."""
        cmd = argv[0]
        args = [a for a in argv[1:] if not a.startswith("-")]
        if cmd == "grep":
            args = args[1:]
        for a in args:
            path = self._resolve(a)
            if cmd in ("head", "tail") and self._denied_read(path):
                return f"{cmd}: cannot open '{a}' for reading: Permission denied"
            if cmd in self._READERS and self._denied_read(path):
                return f"{cmd}: {a}: Permission denied"
            if cmd == "ls" and self._denied_read(path):
                inside = self._protected_dir(path)
                return (f"ls: cannot open directory '{a}': Permission denied" if inside == path
                        else f"ls: cannot access '{a}': Permission denied")
            if cmd == "cd" and self._protected_dir(path) is not None:
                return f"bash: cd: {a}: Permission denied"
            if cmd in ("touch", "mkdir", "rm", "rmdir", "cp", "mv", "ln", "chmod", "chown", "tee") \
                    and not self._may_write(path):
                verb = {"touch": "cannot touch", "mkdir": "cannot create directory", "rm": "cannot remove",
                        "rmdir": "failed to remove", "chmod": "changing permissions of",
                        "chown": "changing ownership of"}.get(cmd, "cannot create regular file")
                tail = "Operation not permitted" if cmd in ("chmod", "chown") else "Permission denied"
                return f"{cmd}: {verb} '{a}': {tail}"
        return None

    # ── cwd and modes ──────────────────────────────────────────────────────

    def _cmd_pwd(self, argv):
        if len(argv) != 1 or not self.reg.cwd():
            return False, None
        return True, self.reg.cwd()

    # ── creating, copying, moving, removing (OSCAR Sec. IV-A) ───────────────

    def _virtual(self, *paths) -> bool:
        return any(p == v or p.startswith(v + "/") for p in paths for v in _VIRTUAL)

    def _parent(self, path):
        """('dir'|'notdir'|'missing'|'unknown', real parent) for path's directory."""
        parent = posixpath.dirname(path) or "/"
        real = self._target(parent)
        if real is None:
            return ("missing" if self._missing(parent) else "unknown"), None
        return ("dir" if self._kind(real) == "dir" else "notdir"), real

    def _cmd_cd(self, argv):
        if argv[1:] == ["-"]:                  # bash prints where `cd -` lands
            prev = self.reg.oldpwd
            if prev is None:
                return True, "bash: cd: OLDPWD not set"
            if not self.reg.set_cwd(prev):
                return False, None
            self._replay(f"cd {shlex.quote(prev)}")
            self.changed = True
            return True, prev
        if len(argv) > 2 and not any(a.startswith("-") for a in argv[1:]):
            return True, "bash: cd: too many arguments"   # Cowrie would cd to the first
        if len(argv) > 2 or (len(argv) == 2 and argv[1].startswith("-")):
            return False, None
        if len(argv) == 1 or argv[1] == "~":
            target = (self.users().get(self.username) or {}).get("home", "/root")
            arg = target
        else:
            arg, target = argv[1], argv[1]
        path = self._resolve(target)
        real = self._target(path) if self._kind(path) else None
        if real is None:
            if self._kind(path) is None and self._missing(path):
                return True, f"bash: cd: {arg}: No such file or directory"
            return False, None
        if self._kind(real) != "dir":
            return True, f"bash: cd: {arg}: Not a directory"
        if not self.reg.set_cwd(real):
            return False, None
        self._replay(f"cd {shlex.quote(real)}")
        self.changed = True
        return True, ""
