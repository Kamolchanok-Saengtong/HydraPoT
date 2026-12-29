"""
shell/session_steps/syntax.py -- Step 1: shell syntax bash answers itself (blank lines, errors,
assignments, bare redirects).

A mixin of shell.session.Session: every name it uses is the session's own.
"""
import os
import re
from shell.commands.syntax import syntax_error
from shell.state import tracker as state_mod


class SyntaxStep:
    def _bash_syntax(self, t):
        """Empty lines, bash's own syntax errors, assignments and bare redirects."""
        cmd, actual_cmd, actual_base, lookup_base = t.cmd, t.actual, t.base, t.lookup
        fi_score, t_start, force_agent = t.fi, t.t_start, t.force
        # A line that is only a comment (or empty) prints nothing in bash: no agent needed
        if force_agent is None and not actual_cmd:
            return self._finish(cmd, "cowrie", "", fi_score, t_start)

        # A line bash itself rejects gets bash's own error, not a model's guess or silence.
        if force_agent is None:
            _bad = syntax_error(actual_cmd)
            if _bad:
                return self._finish(cmd, "cowrie", _bad, fi_score, t_start, trusted=True)

        # ── shell SYNTAX that produces no output — handle like real bash ──────
        #    A real bash (and Cowrie's real container) treats these as silent;
        #    HydraPoT's command-not-found handler was instead reading the first
        #    token as a "command" and wrongly printing "bash: X: command not
        #    found" (found: 125 FI0 commands lost to Cowrie on this alone).
        #      1. VAR=value / VAR=$(...) [VAR2=... ...]   pure assignment(s) -> silent
        #      2. VAR=value  cmd args...                  env-prefix -> run the REAL cmd
        #      3. >file  / >>file  (redirect only)         -> silent (creates/truncates)
        #    Skipped for force_agent=="cowrie" so the Pure-Cowrie benchmark keeps
        #    measuring the real container, same rule as the cd/chmod block below.
        # one assignment token: NAME= then a value that may be single/double
        # quoted, a $(...) substitution, or bare (bare stops at whitespace) —
        # so VER=$(uname -a) and YEL='[1 ; 33m' count as ONE assignment each.
        # Imported, not redefined: StateTracker._assign records what this
        # pattern decides is silent, so a second copy here could drift and
        # leave an assignment answered but never stored.
        _ASSIGN = state_mod.ASSIGN
        _PURE_ASSIGN = state_mod.PURE_ASSIGN
        _ENV_PREFIX  = re.compile(r"^\s*(?:" + _ASSIGN + r"\s+)+(\S.*)$", re.S)
        if force_agent != "cowrie" and actual_cmd:
            # Answering locally is skipped for EVERY forced arm, not just
            # cowrie: each measurement arm must reach its own agent or the
            # score is this code's, not the agent's. The env-prefix REWRITE
            # below is normalisation, not an answer, so it still applies.
            if force_agent is None and _PURE_ASSIGN.match(actual_cmd):
                # pure assignment(s): wdir="/bin", VER=$(uname -a), A=1 B=2
                # -> bash assigns and prints nothing
                #
                # record() first: this branch used to return without it, so the
                # assigned value was thrown away and a later `eval "$P"` reached
                # its agent with no idea what P held. The output stays empty --
                # real bash is silent here, and routing these to a model for
                # output would only make it invent some.
                self.tracker.record(actual_cmd, "")
                return self._finish(cmd, "cowrie", "", fi_score, t_start)
            _m = _ENV_PREFIX.match(actual_cmd)
            if _m:
                # env-var prefix (LC_ALL=C ls) -> evaluate the REAL command
                actual_cmd  = _m.group(1)
                actual_base = actual_cmd.split()[0]
                lookup_base = os.path.basename(actual_base)
            elif force_agent is None and actual_cmd.lstrip().startswith((">", "<")):
                # redirect with no command (>file, >>file, >.dropper) -> silent, but
                # the file exists afterwards: the rule core creates it and tells Cowrie
                handled, out = self.rulecore.answer(actual_cmd)
                if handled:
                    if self.rulecore.changed:
                        for sync_cmd in self.rulecore.sync_cmds:
                            self.link.sync(sync_cmd)
                    self.link.sync_history(cmd)
                    return self._finish(cmd, "cowrie", out, fi_score, t_start, trusted=True)
                self.tracker.record(actual_cmd, "")
                return self._finish(cmd, "cowrie", "", fi_score, t_start)
        t.actual, t.base, t.lookup = actual_cmd, actual_base, lookup_base
        return None
