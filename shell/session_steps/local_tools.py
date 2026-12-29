"""
shell/session_steps/local_tools.py -- Step 4: tools answered locally: apt, git clone, wget/curl,
users, editors and the static commands.

A mixin of shell.session.Session: every name it uses is the session's own.
"""
import random
import re
import time
from agent_manager.static_handler import dispatch_static, is_static
from shell.commands import git_clone
from shell.commands.rules.common import _human


class LocalToolStep:
    def _local_tool(self, t):
        """Tools answered locally: apt, git clone, downloads, users, editors, static."""
        cmd, actual_cmd, actual_base, lookup_base = t.cmd, t.actual, t.base, t.lookup
        fi_score, t_start, write_fn, cloud_routed = t.fi, t.t_start, t.write, t.cloud_routed
        _cowrie_send = self._cowrie_sender(t)
        # ── apt install — fully local, streamed ───────────────────────────
        if re.search(r'\b(apt|apt-get)\s+install\b', actual_cmd):
            parts = actual_cmd.strip().split()
            try:
                i    = parts.index('install')
                pkgs = [p for p in parts[i+1:] if not p.startswith('-') and len(p) > 1]
            except ValueError:
                pkgs = []
            if pkgs:
                _none = self.sw.missing(pkgs)
                if _none:
                    # apt refuses the whole command and installs nothing
                    output = "\n".join(["Reading package lists... Done", "Building dependency tree",
                                        "Reading state information... Done",
                                        *[f"E: Unable to locate package {p}" for p in _none]])
                    write_fn(output.replace("\n", "\r\n") + "\r\n")
                    return self._finish(cmd, "cowrie", output, fi_score, t_start, streamed=True)
                _had = self.sw.already(pkgs)
                self.sw.install(pkgs)
                output = self.sw.apt_output(pkgs, suite=self._suite, already=_had)
                for line in output.split("\n"):
                    write_fn(line + "\r\n")
                    time.sleep(random.uniform(0.1, 0.4))
                return self._finish(cmd, "cowrie", output, fi_score, t_start, streamed=True)

        # ── git clone — real tree, fetched by Cowrie ──────────────────────
        # Cowrie has no git, so this used to reach the cloud model, which
        # invented a repo. See shell/commands/git_clone.py; anything it cannot serve
        # returns None and falls through to the old path.
        gc = getattr(self.config, "git_clone", None)
        if actual_base == "git" and gc is not None and gc.enabled:
            def _register(target, url, size):
                self.SYSTEM_STATE["files"][self.fs.resolve(target)] = {
                    "content": f"[downloaded from {url}]", "source": url,
                    "perms": "-rw-r--r--", "size": _human(-(-size // 1024)),
                    "backend": "cowrie"}
            text = git_clone.clone(
                actual_cmd, gc,
                run=lambda c: _cowrie_send(c)[0],
                write=write_fn or (lambda _t: None),
                mkdir=lambda c: self.tracker.record(c, "", on_cowrie=True),
                register=_register)
            if text is not None:
                return self._finish(cmd, "cowrie", text, fi_score, t_start,
                               streamed=write_fn is not None)

        # ── wget/curl — REAL download via Cowrie, streamed ───────────────
        # This used to call responders.download_output(): a synthetic transcript
        # that logged as agent "cowrie" without ever contacting Cowrie. It
        # looked perfect and saved nothing, so the attacker's next
        # `cat <file>` returned "No such file or directory" — and the fake
        # log said "Connecting to ...:80" even for an https:// URL, which is
        # a one-line giveaway.
        #
        # Cowrie implements wget/curl for real: it opens the socket, fetches
        # the bytes, and registers the file in its filesystem. CowrieAgent
        # holds one persistent shell per session, so a later `cat` (FI 0 ->
        # cowrie) reads that same filesystem and returns the real content.
        # Verified against the live backend: a 5,278-byte README.md that
        # `ls -la` listed and `cat` printed in full.
        #
        # tracker.record() still runs so SYSTEM_STATE["files"] tracks the
        # download too — that is what the on_device/cloud agents read.
        if actual_base in ("wget", "curl") and re.search(r'https?://', actual_cmd):
            output, used = _cowrie_send(cmd, write_fn=write_fn)
            self.tracker.record(actual_cmd, output, on_cowrie=(used == "cowrie"))
            return self._finish(cmd, used, output, fi_score, t_start, streamed=True)

        if actual_base == "passwd" and not cloud_routed:
            self.fi_manager.process(command=cmd, output="", agent="on_device",
                               session_id=self.SESSION_ID, fi=fi_score, method=self.fi_method)
            self.session.append({"cmd": cmd, "agent": "on_device", "response": ""})
            # An elapsed time, not t_start. This branch used to pass t_start
            # itself -- time.time(), so `passwd` logged a latency_ms of ~1.7e12
            # while every other command logged a few hundred.
            self.telemetry.record(cmd, "on_device", "",
                             fi_score, (time.time() - t_start) * 1000)
            return "", ""
        
        if actual_base in self.INTERACTIVE and not cloud_routed:
            parts = actual_cmd.strip().split()
            if len(parts) < 2:
                output, _ = self.cowrie.send(cmd)
                return self._finish(cmd, "cowrie", output, fi_score, t_start)

            if actual_base == "userdel":
                user_name = parts[-1]
                self.SYSTEM_STATE["users"].pop(user_name, None)
                self.SYSTEM_STATE["shadow"].pop(user_name, None)
                output = ""
                return self._finish(cmd, "cowrie", output, fi_score, t_start)

            # useradd / adduser — register user
            user_name = parts[-1]
            shell_m  = re.search(r'-s\s+(\S+)', actual_cmd)
            shell    = shell_m.group(1) if shell_m else "/bin/bash"
            # useradd's rule: one past the highest uid in UID_MIN..UID_MAX (login.defs)
            uid      = 1 + max([999] + [int(u.get("uid", 0)) for u in self.SYSTEM_STATE["users"].values()
                                        if 1000 <= int(u.get("uid", 0)) < 60000])
            self.SYSTEM_STATE["users"][user_name] = {
                "uid": uid, "gid": uid,
                "home": f"/home/{user_name}", "shell": shell,
            }
            self.SYSTEM_STATE["shadow"][user_name] = "*"
            output = ""
            return self._finish(cmd, "cowrie", output, fi_score, t_start)

        # ── editor (installed, not --version) — silent success ────────────
        if actual_base in self.EDITORS and self.sw.available(actual_base):
            if re.search(r'--version\b|-V\b', cmd):
                output = self.sw.version(lookup_base)
                return self._finish(cmd, "on_device", output, fi_score, t_start)
            else:
                return self._finish(cmd, "on_device", "", fi_score, t_start)

        # ── static commands — guaranteed dispatch, independent of FI/agent ──
        # nmap/ping/traceroute/top/htop/watch/tail-f/editors/pagers hang or misbehave in
        # real Cowrie, so static_handler.py answers them -- whatever the FI band or
        # classify() says. A canned answer pretends the tool exists, so the tool must
        # be in the notebook (stock, extra_tools, or apt-installed); editors answer
        # with their own "not found".
        #
        # A lone version flag asks for the version, not a run: `htop --version` drew
        # a canned top screen with its own uptime, which then contradicted `uptime`.
        # A version we do not know goes on to routing rather than to the canned run.
        argv = actual_cmd.split()
        asks_version = (len(argv) == 2 and argv[1] in ("--version", "-V", "-v")
                        and (actual_base in ("ping", "traceroute", "nmap") or is_static(actual_cmd)))
        if asks_version and self.sw.available(lookup_base) and self.sw.knows_version(lookup_base):
            output = self.sw.version(lookup_base)
            self.tracker.record(actual_cmd, output)
            return self._finish(cmd, "on_device", output, fi_score, t_start)
        if asks_version:
            return None
        if actual_base in ("ping", "traceroute", "nmap") and self.sw.available(lookup_base):
            sim = self._netsim_answer(actual_cmd, actual_base, write_fn)
            if sim is not None:
                self.tracker.record(actual_cmd, sim)
                self.link.sync_history(cmd)
                return self._finish(cmd, "cowrie", sim, fi_score, t_start, streamed=True)
        if is_static(actual_cmd) and (self.sw.available(lookup_base) or actual_base in self.EDITORS):
            # top is drawn from this host's own processes and memory, not a canned
            # frame with another machine's numbers; the canned one stays as fallback
            if actual_base in ("top", "htop"):
                handled, top_out = self.rulecore.answer(actual_cmd)
                if handled:
                    self.link.sync_history(cmd)
                    return self._finish(cmd, "cowrie", top_out, fi_score, t_start, trusted=True)
            output = dispatch_static(actual_cmd, write_fn)
            self.tracker.record(actual_cmd, output)
            return self._finish(cmd, "cowrie", output, fi_score, t_start, streamed=True)

        return None
