"""
shell/commands/rules/installed.py -- What is installed and where: dpkg, apt, which, command -v, type.

A mixin of RuleCore (shell/commands/rulecore.py): `self` is the RuleCore, so
every helper and the session state it holds are available here.
"""
from shell.machine import packages


class InstalledRules:

    # ── packages ───────────────────────────────────────────────────────────

    def _package_rows(self):
        image_rows = self.image.packages() if self.image else []
        if not image_rows:
            return None
        facts = {n: self.inst.get("pkg", n) for n in self.inst.keys("pkg")}
        return packages.table(image_rows, self.extra_packages, facts)

    def _cmd_dpkg(self, argv):
        rows = self._package_rows()
        if rows is None or not self._has("dpkg"):
            return False, None
        cols = 80 if self._peers else int(self.reg.session("cols", 80))
        out = packages.dpkg_list(rows, argv, cols)
        return (True, out) if out is not None else (False, None)

    def _cmd_apt(self, argv):
        if argv[1:] == ["list", "--upgradable"] and self._has("apt"):
            return True, "Listing..." if self._peers else "Listing... Done"
        rows = self._package_rows()
        if rows is None or not self._has("apt"):
            return False, None
        out = packages.apt_list(rows, argv, piped=bool(self._peers), quiet=self._quiet)
        return (True, out) if out is not None else (False, None)

    def _cmd_which(self, argv):
        names = [a for a in argv[1:] if a != "--"]
        if not self.tools or any(a.startswith("-") for a in names):
            return False, None                    # -a and friends: not modelled
        found = [self.tools.path_of(n) for n in names]
        self.status = 0 if names and all(found) else 1
        return True, "\n".join(p for p in found if p)

    def _cmd_command(self, argv):
        if not self.tools or len(argv) < 3 or argv[1] != "-v":
            return False, None
        out, ok = [], True
        for name in argv[2:]:
            kind = self.tools.kind(name)
            if kind in ("keyword", "builtin"):
                out.append(name)
            elif kind == "file":
                out.append(self.tools.path_of(name))
            else:
                ok = False
        self.status = 0 if ok else 1
        return True, "\n".join(out)

    def _cmd_type(self, argv):
        if not self.tools or len(argv) < 2 or any(a.startswith("-") for a in argv[1:]):
            return False, None
        lines, ok = [], True
        for name in argv[1:]:
            kind = self.tools.kind(name)
            if kind == "file":
                lines.append(f"{name} is {self.tools.path_of(name)}")
            elif kind:
                lines.append(f"{name} is a shell {kind}")
            else:
                lines.append(f"bash: type: {name}: not found")
                ok = False
        self.status = 0 if ok else 1
        return True, "\n".join(lines)
