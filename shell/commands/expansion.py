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
# ${NAME:-word} and friends, and ${#NAME}. A word holding another expansion or a
# quote is left as typed: resolving nested forms is not worth a wrong answer.
_PARAM_OP = re.compile(r"\$\{(?:#(?P<len>[A-Za-z_][A-Za-z0-9_]*)"
                       r"|(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?P<op>:-|:\+|-|\+)(?P<word>[^}$`'\"\\]*))\}")
# Outside quotes a value goes in as it is only if bash would read it back the same
# way (words and paths); anything else is quoted so ; | & or * stay plain text.
_PLAIN_VALUE = re.compile(r"[\w ./:@%+=,~-]*")
# ~name at the start of a word: that account's home. Plain ~ and ~/ are left to the
# path resolver, which already reads them as this user's home.
_TILDE_USER = re.compile(r"~(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)(?=/|[\s;|&)]|$)")
_WORD_START = " \t;|&(="


def expand_for_cowrie(cmd: str, lookup) -> str:
    """`cmd` with its variables written in, for Cowrie's shell, which expands none.

    lookup(name) is RuleCore.expansion: ("value", text), ("unset", "") for a name
    with no value, ("command", cmd) for NAME=$(cmd), which Cowrie runs itself, or
    None to leave $name as typed.
    Nothing is evaluated here, and single-quoted text is never touched.
    """
    if "$" not in cmd and "~" not in cmd:
        return cmd
    out, i, quote = [], 0, None
    while i < len(cmd):
        c = cmd[i]
        if c == "\\" and quote != "'":
            out.append(cmd[i:i + 2]); i += 2
            continue
        if c in "'\"" and quote in (None, c):
            quote = None if quote else c
        elif c == "~" and quote is None and (i == 0 or cmd[i - 1] in _WORD_START):
            m = _TILDE_USER.match(cmd, i)
            found = lookup("~" + m.group("name")) if m else None
            if found is not None:
                out.append(found[1])
                i = m.end()
                continue
        elif c == "$" and quote != "'":
            op = _PARAM_OP.match(cmd, i)
            text = _operator(op, lookup) if op else None
            if text is not None:
                out.append(_quoted(text, quote))
                i = op.end()
                continue
            m = _VAR_REF.match(cmd, i)
            found = lookup(m.group("braced") or m.group("bare")) if m else None
            if found is not None:
                kind, text = found
                if kind == "command":
                    out.append(f"$({text})")
                else:
                    out.append(_quoted(text, quote))
                i = m.end()
                continue
        out.append(c); i += 1
    return "".join(out)


def _quoted(text: str, quote) -> str:
    """A value written into the line so bash reads it back as that same text."""
    if quote == '"':
        return re.sub(r'([\\"$`])', r"\\\1", text)
    return text if _PLAIN_VALUE.fullmatch(text) else shlex.quote(text)


def _operator(m, lookup):
    """What ${#X}, ${X:-w}, ${X-w}, ${X:+w} or ${X+w} expand to, or None to leave it."""
    found = lookup(m.group("len") or m.group("name"))
    if found is None or found[0] == "command":
        return None                      # a value we do not have
    is_set, value = found[0] == "value", found[1]
    if m.group("len"):
        return str(len(value))
    op, word = m.group("op"), m.group("word")
    if op == ":-":
        return value if is_set and value else word
    if op == "-":
        return value if is_set else word
    if op == ":+":
        return word if is_set and value else ""
    return word if is_set else ""        # +
