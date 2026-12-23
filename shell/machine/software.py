"""
shell/machine/software.py — what is installed on the fake box.

Everything that answers "does this command exist, what version is it, and what
does apt print when you install it". Was seven closures scattered through
main.py's 1,500-line handler.

WHY THESE BELONG TOGETHER. `apt install nmap` has to make `nmap -V` start
working and `nmap` stop saying "command not found" -- three questions, one
answer, and they drifted apart when the code that answered them lived in three
places. Registering an install therefore lives here too: it writes only
state["installed"] and state["versions"], which is exactly what this module is
about. (Contrast shell/state/fakefs.py, which is strictly read-only, because the
things that mutate ITS state -- cwd, tracked files -- belong to other jobs.)

THREE TIERS OF "INSTALLED", and they mean different things:

    base          what a stock install has (plugins/ubuntu_commands.txt, read from
                    the real image) + system_state.extra_tools - missing_tools.
                    Always available, never install-gated.
    pre_installed   config.yaml system_state.pre_installed. Present at boot but
                    NOT base -- wget, curl. Routing treats these differently
                    from something the attacker installed themselves.
    installed       what this session installed. Per-session, so one attacker's
                    `apt install nmap` is invisible to every other session.

PER-SESSION. `state` is held by reference, so the object always sees the live
dict as the session mutates it.
"""
import functools
import os
import random
import re
import subprocess

# Shell builtins handled directly in main.py's dispatcher. Listed so
# availability and version checks treat them as present too -- otherwise
# `cd --version` reported "command not found" for a thing bash itself provides.
SHELL_BUILTINS = frozenset({
    "cd", "exit", "logout", "clear", "alias", "export",
    "history", "source", "bg", "fg", "jobs", "umask",
})


@functools.lru_cache(maxsize=None)
def _bash_list(flag: str) -> frozenset:
    # The image's bash first (plugins/image_snapshot.py saves compgen's output). The
    # host's bash is only a fallback: macOS ships bash 3.2, which lacks compopt and
    # coproc, so the fake Ubuntu's builtins changed with the machine running it.
    from core import snapshot
    snap = snapshot.load()
    saved = snap.text({"-b": "/bash_builtins.txt", "-k": "/bash_keywords.txt"}[flag]) if snap else None
    if saved is not None:
        return frozenset(saved.split())
    try:
        out = subprocess.run(["bash", "-c", f"compgen {flag}"], capture_output=True,
                             text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return frozenset()
    return frozenset(out.split())


def bash_builtins() -> frozenset:
    return _bash_list("-b")


def bash_keywords() -> frozenset:
    return _bash_list("-k")


def bash_words() -> frozenset:
    """Builtins and reserved words of the fake machine's bash.

    Asked of bash itself (compgen, in the image) rather than listed here, so `unset`,
    `help`, `for` and the rest are real by the same rule the shell uses.
    """
    return bash_builtins() | bash_keywords() | SHELL_BUILTINS


# A word that could name a command: no shell syntax in it and not a flag. Any
# script is allowed, since bash does not care what letters a command is spelled in.
COMMAND_WORD = re.compile(r"^(?![-~%@^,])[^\s;&|<>(){}\[\]$`'\"\\*?!#=/]+$")


# shell/machine/software.py -> repo root is three levels up
_STOCK_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "plugins", "ubuntu_commands.txt")


def _read_commands(path=None) -> dict:
    """{command: path} from the snapshot (plugins/ubuntu_commands.py writes it).
    A line with no path is a bare name. Empty if the file is missing."""
    path = path or _STOCK_FILE
    if not os.path.isabs(path):
        path = os.path.join(os.path.dirname(_STOCK_FILE), os.pardir, path)
    out = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    name, _, where = line.partition(" ")
                    out[name] = where.strip()
    except OSError:
        pass
    return out


def stock_commands(path=None) -> frozenset:
    """What a stock install already has."""
    return frozenset(_read_commands(path))


def stock_command_paths(path=None) -> dict:
    """{command: where `which` finds it} on a stock install."""
    return {n: p for n, p in _read_commands(path).items() if p}


_PACKAGES_FILE = os.path.join(os.path.dirname(_STOCK_FILE), "ubuntu_packages.txt")


def stock_packages(path=None) -> dict:
    """{package: version} a stock install ships, from plugins/ubuntu_packages.txt."""
    path = path or _PACKAGES_FILE
    if not os.path.isabs(path):
        path = os.path.join(os.path.dirname(_STOCK_FILE), os.pardir, path)
    out = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    name, _, ver = line.partition(" ")
                    out[name] = ver
    except OSError:
        pass
    return out


_INDEX_CACHE = {}


def apt_index(suite: str) -> dict:
    """{package: (version, pocket/component, download_bytes, installed_kb)} for a release.

    Read-only reference data from Ubuntu's archive (tools/build_apt_index.py), so one copy
    serves every session. Empty when there is no index for this release: the fake apt then
    accepts any name, as it did before the index existed.
    """
    if suite not in _INDEX_CACHE:
        import gzip
        out = {}
        path = os.path.join(os.path.dirname(_STOCK_FILE), f"apt_index_{suite}.txt.gz")
        try:
            with gzip.open(path, "rt", encoding="utf-8") as fh:
                for line in fh:
                    name, ver, where, size, inst = line.split()
                    out[name] = (ver, where, int(size), int(inst))
        except (OSError, ValueError):
            out = {}
        _INDEX_CACHE[suite] = out
    return _INDEX_CACHE[suite]


def apt_size(n: float) -> str:
    """Bytes as apt prints them: SI units, '1,627 kB', '25.4 MB'."""
    for unit in ("B", "kB", "MB", "GB", "TB"):
        if n < 100 and unit != "B":
            return f"{n:.1f} {unit}"
        if n < 10000:
            return f"{n:,.0f} {unit}"
        n /= 1000
    return f"{n:.1f} PB"


def upstream(version: str) -> str:
    """'1:2.25.1-1ubuntu3.14' -> '2.25.1': the number a tool reports about itself."""
    v = version.split(":", 1)[-1]
    return v.rsplit("-", 1)[0] if "-" in v else v


def parse_base_tools(raw) -> set:
    """config.yaml's base_tools -> a set.

    The YAML is written comma-per-line for readability, so one entry may list
    several tools. Parsed here rather than demanding one tool per line.
    """
    tools = set()
    for entry in (raw or []):
        for tool in str(entry).split(","):
            tool = tool.strip()
            if tool:
                tools.add(tool)
    return tools


def random_version() -> str:
    """A plausible x.y.z for a package config.yaml pins no version for."""
    return f"{random.randint(1, 3)}.{random.randint(0, 19)}.{random.randint(0, 9)}"


def canonical_package(pkg: str) -> str:
    """Versioned package name -> the command it actually provides.

    `apt install gcc-11` must make `gcc` work. NOT for python: `python3.11` is
    a command of its own and leaves `python3` pointing where it did.
    """
    for pattern, name in ((r'^gcc-\d+', "gcc"), (r'^g\+\+-\d+', "g++"),
                          (r'^ruby\d+\.\d+', "ruby"), (r'^php\d+\.\d+', "php"),
                          (r'^nodejs\d+', "node")):
        if re.match(pattern, pkg):
            return name
    return pkg


class Software:
    """One session's installed-software view.

        sw = Software(SYSTEM_STATE, base_tools=..., tool_packages=...,
                      default_versions=...)
        sw.available("nmap")      -> False
        sw.install(["nmap"])      -> registers it
        sw.available("nmap")      -> True
        sw.version("nmap")        -> "nmap 2.7.0"
    """

    def __init__(self, state: dict, base_tools=(), tool_packages=None,
                 default_versions=None, pre_installed=(),
                 stock=(), extra_tools=(), missing_tools=(), stock_pkgs=None, stock_paths=None,
                 archive=None):
        self.state = state
        # stock install, plus what this persona adds, minus what it lacks
        self._missing_tools = parse_base_tools(missing_tools)
        self._extra_tools = parse_base_tools(base_tools) | parse_base_tools(extra_tools)
        self.stock_paths = dict(stock_paths or {})
        present = (set(stock) - parse_base_tools(missing_tools)) \
            | parse_base_tools(base_tools) | parse_base_tools(extra_tools)
        self.builtins = frozenset(present) | SHELL_BUILTINS | bash_words()
        # Package names are distro-specific DATA (config.yaml
        # system_state.tool_packages); the logic that uses the mapping is here.
        self.tool_packages = dict(tool_packages or {})
        # Version strings pin the persona to a distro release, so they come from
        # config.yaml rather than being literals in code.
        self.default_versions = dict(default_versions or {})
        # Shipped with the box = what the stock image has + what the persona adds.
        # Only the persona's own entries are seeded into the session state; the
        # stock ones are a lookup, so they cost the prompt nothing.
        self.stock_pkgs = dict(stock_pkgs or {})
        self.archive = archive or {}      # the release's package index; {} = accept any name
        self.pre_installed = list(pre_installed or [])
        self._shipped = set(self.stock_pkgs) | set(self.pre_installed)

    # ── availability ────────────────────────────────────────────────────────

    def available(self, cmd_base: str) -> bool:
        """Is this command present? Base tool, installed package, or a command
        provided by an installed package (`nc` from `netcat`)."""
        if cmd_base in self.builtins:
            return True
        if cmd_base in self.state["installed"]:
            return True
        pkg = self.tool_packages.get(cmd_base)
        return bool(pkg and pkg in self.state["installed"])

    def path_of(self, name: str):
        """Where `which` finds a command, or None. A file-backed command only:
        stock (path read from the image), an extra, or one this session installed."""
        if name in self._missing_tools:
            return None
        if name in self.stock_paths:
            return self.stock_paths[name]
        if name in self._extra_tools or name in self.state["installed"]:
            return f"/usr/bin/{name}"
        pkg = self.tool_packages.get(name)
        return f"/usr/bin/{name}" if pkg and pkg in self.state["installed"] else None

    def kind(self, name: str):
        """How bash resolves a name: keyword, builtin, file, or None."""
        if name in bash_keywords():
            return "keyword"
        if name in bash_builtins():
            return "builtin"
        return "file" if self.path_of(name) else None

    def installed_by_attacker(self, cmd_base: str) -> bool:
        """Present, but NOT base and NOT there at boot -- the attacker put it
        here. Routing cares: a tool they installed themselves is worth a better
        agent than a coreutil."""
        if cmd_base in self.builtins:
            return False
        if (cmd_base in self.state["installed"]
                and cmd_base not in self._shipped):
            return True
        pkg = self.tool_packages.get(cmd_base)
        return bool(pkg and pkg in self.state["installed"]
                    and pkg not in self._shipped)

    # ── versions ────────────────────────────────────────────────────────────

    def knows_version(self, cmd_base: str) -> bool:
        """True when version() would report a real version, not its made-up fallback."""
        return (cmd_base in self.state["versions"] or cmd_base in self.default_versions
                or cmd_base in self.state["installed"] or cmd_base in self.stock_pkgs)

    def version(self, cmd_base: str) -> str:
        """`--version` output, decided once and remembered.

        Cached into state["versions"] on first ask so the same tool never
        reports two different versions in one session -- a contradiction an
        attacker can probe for with two identical commands.
        """
        if cmd_base in self.state["versions"]:
            return self.state["versions"][cmd_base]
        if cmd_base in self.default_versions:
            self.state["versions"][cmd_base] = self.default_versions[cmd_base]
            return self.state["versions"][cmd_base]
        info = self.state["installed"].get(cmd_base, {})
        if not info and cmd_base in self.stock_pkgs:
            info = {"version": self.stock_pkgs[cmd_base]}
        ver = (info.get("version_str")
               or f"{cmd_base} version {info.get('version', '1.0.0')}")
        self.state["versions"][cmd_base] = ver
        return ver

    # ── installing ──────────────────────────────────────────────────────────

    def seed_pre_installed(self):
        """Register what the box ships with, at session start.

        The version NUMBER is parsed out of the configured display string so
        `wget --version` and the apt output agree -- they were two independent
        strings before, and disagreed.
        """
        for pkg in self.pre_installed:
            if pkg in self.state["installed"]:
                continue
            display = self.default_versions.get(pkg)
            match = re.search(r'(\d+\.\d+(?:\.\d+)*)', display or "")
            ver_num = match.group(1) if match else "1.0.0"
            self.state["installed"][pkg] = {
                "version": ver_num,
                "version_str": display or f"{pkg} version {ver_num}",
            }

    def missing(self, pkgs: list) -> list:
        """Names the release has no package for: apt answers E: Unable to locate package.

        Empty without an index, and for anything the image ships or this session installed."""
        if not self.archive:
            return []
        return [p for p in pkgs if p not in self.archive and p not in self._shipped
                and canonical_package(p) not in self.state["installed"]]

    def already(self, pkgs: list) -> list:
        """Of these, the ones the box has before this install. Ask BEFORE install()."""
        return [p for p in pkgs if p in self._shipped
                or canonical_package(p) in self.state["installed"]]

    def install(self, pkgs: list, log=print):
        """Register packages as installed. Idempotent per package."""
        for pkg in pkgs:
            name = canonical_package(pkg)
            if name in self.state["installed"]:
                continue
            # The release's own version: the image's if it ships the package, else the archive's.
            ver_num = (self.stock_pkgs.get(name) or (self.archive.get(pkg) or ("",))[0]
                       or random_version())
            up = upstream(ver_num)
            reported = f"Python {up}" if re.fullmatch(r"python\d(\.\d+)?", name) else f"{name} {up}"
            self.state["installed"][name] = {
                "version": ver_num,
                "version_str": self.default_versions.get(name) or reported,
            }
            if log:
                log(f"[state] installed: {name} {ver_num}")

    def apt_output(self, pkgs: list, suite: str = "focal", already=()) -> str:
        """What `apt install` prints. Call install() first -- this reads the
        versions that registered, so the transcript matches the state.

        `suite` is the release the image is (its lsb-release codename), not a
        literal: the machine is Ubuntu 20.04 and must not fetch from jammy."""
        done = [p for p in pkgs if p in already]
        pkgs = [p for p in pkgs if p not in already]
        said = [f"{p} is already the newest version "
                f"({self.state['installed'].get(canonical_package(p), {}).get('version') or self.stock_pkgs.get(p, '')})."
                for p in done]
        if not pkgs:
            return "\n".join(["Reading package lists... Done", "Building dependency tree",
                              "Reading state information... Done", *said,
                              "0 upgraded, 0 newly installed, 0 to remove and 259 not upgraded."])
        def ver(pkg):
            return self.state["installed"][canonical_package(pkg)]["version"]

        def facts(pkg):
            """(pocket/component, download bytes, installed bytes) -- the archive's, else a guess."""
            row = self.archive.get(pkg)
            if row:
                return row[1], row[2], row[3] * 1024
            size = random.randint(200, 900) * 1000
            return f"{suite}/main", size, int(size * 2.2)

        rows = [facts(p) for p in pkgs]
        download = sum(r[1] for r in rows)
        lines = [
            "Reading package lists... Done",
            "Building dependency tree",
            "Reading state information... Done",
            *said,
            "The following NEW packages will be installed:",
            f"  {' '.join(pkgs)}",
            f"0 upgraded, {len(pkgs)} newly installed, 0 to remove and 259 not upgraded.",
            f"Need to get {apt_size(download)} of archives.",
            f"After this operation, {apt_size(sum(r[2] for r in rows))} of additional disk space will be used.",
        ]
        lines += [f"Get:{i} http://archive.ubuntu.com/ubuntu {r[0]} amd64 {pkg} amd64 {ver(pkg)} "
                  f"[{apt_size(r[1])}]" for i, (pkg, r) in enumerate(zip(pkgs, rows), 1)]
        lines += [f"Fetched {apt_size(download)} in 1s ({apt_size(download)}/s)"]
        for pkg in pkgs:
            deb = f"{pkg}_{ver(pkg).replace(':', '%3a')}_amd64.deb"
            lines += [f"Selecting previously unselected package {pkg}.",
                      "(Reading database ... 177887 files and directories currently installed.)",
                      f"Preparing to unpack .../{deb} ...",
                      f"Unpacking {pkg} ({ver(pkg)}) ..."]
        lines += [f"Setting up {pkg} ({ver(pkg)}) ..." for pkg in pkgs]
        mandb = self.stock_pkgs.get("man-db") or (self.archive.get("man-db") or ("",))[0]
        if mandb:
            lines.append(f"Processing triggers for man-db ({mandb}) ...")
        return "\n".join(lines)

    def remove(self, pkgs: list):
        """`apt remove/purge` -- drop the package and its cached version."""
        for pkg in pkgs:
            self.state["installed"].pop(pkg, None)
            self.state["versions"].pop(pkg, None)
