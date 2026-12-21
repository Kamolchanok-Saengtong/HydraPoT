"""Constants and small formatting helpers shared by the rule-core mixins."""
import math
import re


# The port the fake sshd listens on, as `ss -tlnp` shows it; SSH_CONNECTION names it
_SSH_PORT = 22
_SPECIAL = set("|;<>`")
# Facts that describe the world rather than one path
_NON_PATH_RELS = frozenset({"session", "event", "env", "proc", "cwd", "user", "uid", "gid", "home", "shell"})
_PS_NUMERIC = frozenset({"PID", "PPID", "%CPU", "%MEM", "VSZ", "RSS", "C"})
_LS_FLAGS = set("laA1hd")
# Kernel-provided trees: a write there is not a file in a directory
_VIRTUAL = ("/proc", "/sys", "/dev", "/run")


def _human(kib: int) -> str:
    size, unit = float(kib), "K"
    for nxt in ("M", "G", "T"):
        if size < 1024:
            break
        size, unit = size / 1024, nxt
    if unit == "K":
        return f"{int(size)}K" if kib else "0"
    return f"{size:.1f}{unit}" if size < 10 else f"{math.ceil(size)}{unit}"


def _apply_mode(spec: str, mode: int, is_dir: bool):
    """chmod's mode arithmetic: octal, or symbolic like u+x,go-w; None if unknown."""
    if re.fullmatch(r"[0-7]{3,4}", spec):
        return int(spec, 8)
    bits = {"r": 0o444, "w": 0o222, "x": 0o111}
    who_bits = {"u": 0o700, "g": 0o070, "o": 0o007, "a": 0o777}
    for clause in spec.split(","):
        m = re.fullmatch(r"([ugoa]*)([+=-])([rwxX]*)", clause)
        if not m:
            return None
        who, op, perms = m.groups()
        # No "who": everyone, minus what umask 022 would mask
        mask = sum(who_bits[w] for w in set(who)) if who else 0o777 & ~0o022
        change = 0
        for p in perms:
            if p == "X":
                if is_dir or mode & 0o111:
                    change |= 0o111
            else:
                change |= bits[p]
        change &= mask
        if op == "+":
            mode |= change
        elif op == "-":
            mode &= ~change
        else:
            mode = (mode & ~mask) | change
    return mode


def _ps_user(name: str) -> str:
    """procps shows a user name wider than 8 as its first 7 characters and `+`."""
    return name if len(name) <= 8 else name[:7] + "+"


def _hms(seconds: int) -> str:
    return f"{seconds // 3600:02d}:{seconds % 3600 // 60:02d}:{seconds % 60:02d}"
