"""
shell/session_steps/state.py -- Steps 2-3: answers from the session's state, and the experiment arms.

A mixin of shell.session.Session: every name it uses is the session's own.
"""
from shell.commands import pipeline


class StateSteps:
    def _service(self, t, unchanged):
        """systemctl/service from the session's services, or None to route it."""
        # `systemctl status ssh | head -3` is the same answer, filtered: piped, it
        # went to a model that never saw the stop. Only when every filter is one
        # we run exactly, and checked first so a failed pipe changes no service.
        stages = pipeline.split_pipes(t.actual) or [t.actual]
        if not all(pipeline.run_filter(f, "") is not None for f in stages[1:]):
            return None
        svc_out = self.responders.service_answer(stages[0], self._now(), unchanged=unchanged)
        if svc_out is None:
            return None
        for f in stages[1:]:
            svc_out = pipeline.run_filter(f, svc_out)[0]
        return self._finish(t.cmd, "on_device", svc_out, t.fi, t.t_start)

    def _from_state(self, t):
        """Services the attacker changed, and uname from config."""
        cmd, actual_cmd, actual_base = t.cmd, t.actual, t.base
        fi_score, t_start, force_agent = t.fi, t.t_start, t.force
        # A service the attacker stopped or started must not be answered by a
        # model that never saw the change. Unchanged services route as usual.
        if force_agent is None and actual_base in ("systemctl", "service"):
            done = self._service(t, unchanged=False)
            if done is not None:
                return done

        # uname is the machine's identity, which config.yaml declares. A model
        # answered it before and invented the kernel build date, so `uname -a`
        # contradicted `uname -v`. responders.uname reads config, never a model.
        if force_agent is None and actual_base == "uname":
            handled, uname_out = self.responders.uname(actual_cmd)
            if handled:
                return self._finish(cmd, "cowrie", uname_out, fi_score, t_start, trusted=True)

        # cd, chmod and unset are NOT answered here. An earlier local answerer took
        # 249 of FI2's 258 commands and scored worse than real Cowrie (judge 3.28
        # vs 4.41): it resolved paths the real tool echoes verbatim, never
        # expanded globs, and let `cd` into a missing directory succeed. Removed;
        # routing by FI band decides them, like every other command.

        return None

    def _forced_arm(self, t):
        """Experiment arms: send the command to the agent being measured."""
        cmd, actual_cmd, actual_base, fi_score = t.cmd, t.actual, t.base, t.fi
        t_start, force_agent = t.t_start, t.force
        # ── evaluation-only forced routing ───────────────────────────────────
        # force_agent is only set by the eval framework (run_partB.py).
        # Production always calls handle(cmd, write_fn, read_fn) — force_agent
        # defaults to None and this block is completely skipped.
        if force_agent is not None:
            if force_agent == "cloud":
                agent = "cloud"
                sys_p, usr_p = self._build_agent_prompt(agent, actual_cmd, actual_base)
                output = self.models.send(self.cloud, sys_p, usr_p, cmd=actual_cmd)
                self.link.sync_history(cmd)
                self.tracker.record(actual_cmd, output)
                return self._finish(cmd, agent, output, fi_score, t_start)
            elif force_agent == "on_device":
                # Must mirror the forced cloud branch above and the natural
                # on-device path below, or this measurement arm is not the
                # pipeline it claims to measure: both the virtual-file prompt
                # extra and the Cowrie history-sync were missing here, so the
                # arm skipped a round-trip production actually pays.
                agent = "on_device"
                sys_p, usr_p = self._build_agent_prompt(agent, actual_cmd, actual_base)
                output = self.models.send(self.ondevice, sys_p, usr_p, cmd=actual_cmd)
                self.link.sync_history(cmd)
                self.tracker.record(actual_cmd, output)
                return self._finish(cmd, agent, output, fi_score, t_start)
            elif force_agent == "cowrie":
                # Measurement arm — must reach the real container (no fallback).
                # Catch Cowrie up first so it reads the creator's synced state.
                agent  = "cowrie"
                self.link.catch_up()
                gen = self.cowrie.generation
                output, _ = self.cowrie.send(cmd)
                if self.cowrie.generation != gen:    # reconnected mid-command → shell wiped
                    self.link.catch_up()             # rebuild, then run against real state
                    output, _ = self.cowrie.send(cmd)
                self.tracker.record(actual_cmd, output, on_cowrie=True)
                return self._finish(cmd, agent, output, fi_score, t_start)
        return None
