"""Shell syntax errors, worded by bash itself.

A line such as `|im_end|><|im_start|>system hi` is not a command: bash refuses it before
running anything, and says so. Handing it to a model, or treating a leading `<` as a silent
redirect, printed nothing where a real shell prints an error.

`bash -n` only parses; it never runs the line. The grammar is the part of bash that is the
same on every machine, so asking the host's parser is not reading the host's identity.
"""
import functools
import re
import subprocess

_TOKEN = re.compile(r"syntax error near unexpected token `[^']*'")

# bash can only report an unexpected token if the line has an operator or a
# reserved word in it. Every other line (most of them: `uname -a`, `cat x`)
# skips the subprocess, which cost a fork and ~20 ms on every command.
_OPERATORS = set("|&;()<>")
_RESERVED = frozenset({"if", "then", "else", "elif", "fi", "case", "esac", "for", "select", "while",
                       "until", "do", "done", "in", "function", "time", "{", "}", "!", "[[", "]]", "coproc"})


def _could_fail(cmd: str) -> bool:
    return bool(_OPERATORS.intersection(cmd)) or not _RESERVED.isdisjoint(cmd.split())


def syntax_error(cmd: str):
    """-> "bash: syntax error near unexpected token `|'" for a line bash rejects, else None.

    Only the unexpected-token error: an unclosed quote makes a real terminal wait for more
    input instead of failing, so that case is left to the normal path.
    """
    if not cmd or "\n" in cmd.strip() or not _could_fail(cmd):
        return None
    return _bash_says(cmd)


@functools.lru_cache(maxsize=4096)
def _bash_says(cmd: str):
    """bash's verdict on one line. Cached: the grammar does not change, and bots
    send the same lines over and over."""
    try:
        done = subprocess.run(["bash", "--norc", "--noprofile", "-n", "-c", cmd],
                              capture_output=True, text=True, timeout=2, env={"PATH": "/usr/bin:/bin"})
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode == 0:
        return None
    m = _TOKEN.search(done.stderr)
    return f"bash: {m.group(0)}" if m else None
