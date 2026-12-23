"""
shell/commands/expansion.py -- write a session's variables into a command line.

Cowrie's shell expands no variables at all, and the rule core reads commands
word by word, so both are given the line as bash would have it after parameter
expansion. RuleCore.expansion decides each name's value.
"""
import re
import shlex

_VAR_REF = re.compile(r"\$(?:\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*|[?$#!@*0-9-])\}"
                      r"|(?P<bare>[A-Za-z_][A-Za-z0-9_]*|[?$#!@*0-9-]))")
# Outside quotes a value goes in as it is only if bash would read it back the same
# way (words and paths); anything else is quoted so ; | & or * stay plain text.
_PLAIN_VALUE = re.compile(r"[\w ./:@%+=,~-]*")


def expand_for_cowrie(cmd: str, lookup) -> str:
    """`cmd` with its variables written in, for Cowrie's shell, which expands none.

    lookup(name) is RuleCore.expansion: ("value", text), ("command", cmd) for
    NAME=$(cmd), which Cowrie runs itself, or None to leave $name as typed.
    Nothing is evaluated here, and single-quoted text is never touched.
    """
    if "$" not in cmd:
        return cmd
    out, i, quote = [], 0, None
    while i < len(cmd):
        c = cmd[i]
        if c == "\\" and quote != "'":
            out.append(cmd[i:i + 2]); i += 2
            continue
        if c in "'\"" and quote in (None, c):
            quote = None if quote else c
        elif c == "$" and quote != "'":
            m = _VAR_REF.match(cmd, i)
            found = lookup(m.group("braced") or m.group("bare")) if m else None
            if found is not None:
                kind, text = found
                if kind == "command":
                    out.append(f"$({text})")
                elif quote == '"':
                    out.append(re.sub(r'([\\"$`])', r"\\\1", text))
                else:
                    out.append(text if _PLAIN_VALUE.fullmatch(text) else shlex.quote(text))
                i = m.end()
                continue
        out.append(c); i += 1
    return "".join(out)
