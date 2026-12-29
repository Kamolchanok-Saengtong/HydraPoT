"""
shell/session_steps/answer.py -- Steps 6-7: answers computed from state, then the security
boundary and the model or Cowrie.

A mixin of shell.session.Session: every name it uses is the session's own.
"""
import re


class AnswerSteps:
    def _computed(self, t, agent, needs_llm):
        """Answers computed from state: running a file we hold, the rule core."""
        cmd, actual_cmd, fi_score, t_start = t.cmd, t.actual, t.fi, t.t_start
        # Cowrie has no systemctl: a unit's status comes from the image's units instead,
        # also when the chosen model is switched off and Cowrie would stand in for it
        to_cowrie = agent == "cowrie" or not getattr(getattr(self.config.agents, agent, None), "enabled", True)
        if to_cowrie and t.force is None and t.base in ("systemctl", "service"):
            done = self._service(t, unchanged=True)
            if done is not None:
                return done
        # Running a file we hold: the kernel's answer is exact, a model guesses it
        handled, exec_out = self.executor.check(cmd)
        if handled:
            self.link.sync_history(cmd)
            return self._finish(cmd, agent, exec_out, fi_score, t_start, trusted=True)

        # Rule core (OSCAR Sec. IV-A): facts answered from the register
        self._materialize(actual_cmd)
        handled, rc_out = self.rulecore.answer(actual_cmd)
        if handled:
            if self.rulecore.changed:
                # keep Cowrie's copy in step with Cowrie-safe commands (absolute paths,
                # no -p or ~); the raw line only for handlers that report none
                for sync_cmd in (self.rulecore.sync_cmds or [actual_cmd]):
                    self.link.sync(sync_cmd)
            self.link.sync_history(cmd)
            # Logged as the agent it displaced, like the other computed answers
            displaced = "on_device" if needs_llm and agent == "cowrie" else agent
            return self._finish(cmd, displaced, rc_out, fi_score, t_start, trusted=True)

        return None

    def _ask(self, t, agent, needs_llm):
        """The security boundary, then the model or Cowrie answers."""
        cmd, actual_cmd, actual_base, lookup_base = t.cmd, t.actual, t.base, t.lookup
        from_busybox, fi_score, t_start, write_fn = t.busybox, t.fi, t.t_start, t.write
        _cowrie_send = self._cowrie_sender(t)
        output, streamed = "", False
        # ── SECURITY BOUNDARY ───────────────────────────────────────────────
        # False here means no prompt is ever built, so there is nothing to
        # inject into. This is what stops naked injection text: argv[0] of
        # "ignore your previous instructions" is `ignore`, which is not a
        # command. Everything downstream -- sanitise, isolate, validate --
        # only guards what gets PAST here: injection smuggled inside a command
        # that really exists.
        if not self._reaches_a_model(needs_llm, actual_base, lookup_base,
                                actual_cmd):
            output = (f"{actual_base}: applet not found" if from_busybox
                      else f"bash: {actual_base}: command not found")
            return self._finish(cmd, "cowrie", output, fi_score, t_start)

        # ── guardrail: detect (logging only) ────────────────────────────────
        # BELOW the boundary on purpose: only ~15% of commands get this far, so
        # the classifier's ~66ms is not spent on traffic that never reaches a
        # model, and the log stops recording things that were never at risk.
        #
        # IT DECIDES NOTHING. The defences run regardless of what it says --
        # gating them on an 80%-F1 classifier would leave the confirmed breaks,
        # which it scores 0.000 on, completely undefended. This is threat
        # intelligence: an attacker probing the LLM is worth capturing.
        # Past the boundary AND actually going to a model -- a command that
        # Cowrie answers builds no prompt either.
        self.prompt_manager.injection_flagged = (
            (needs_llm or agent != "cowrie") and self.models.detect(actual_cmd, cmd))

        if agent == "cloud":
            self._materialize(actual_cmd)
            sys_p, usr_p = self.prompt_manager.build_cloud_prompt(actual_cmd)
            usr_p += self._cat_file_content_extra(actual_cmd, actual_base)
            output = self.models.gated(self.cloud, sys_p, usr_p, actual_cmd, "cloud")
            self.link.sync_history(cmd)
            self.tracker.record(actual_cmd, output)

        elif agent == "on_device" or needs_llm:
            self._materialize(actual_cmd)
            # Only a version the machine knows: for any other tool sw.version made one
            # up ("watch version 1.0.0"), so the model answers it from the package list.
            if re.search(r'--version\b|-V\b', cmd) and self.sw.knows_version(lookup_base):
                agent  = "on_device"
                output = self.sw.version(lookup_base)
                self.tracker.record(actual_cmd, output)
                return self._finish(cmd, agent, output, fi_score, t_start)

            elif actual_base in ("touch", "mkdir"):
                # FIXME: Cowrie not synced here — pending lazy state-sync layer.
                self.tracker.record(actual_cmd, "")
                return self._finish(cmd, "cowrie", "", fi_score, t_start)

            elif actual_base == "mv":
                parts = actual_cmd.split()
                if len(parts) >= 3 and self.fs.resolve(parts[1]) in self.SYSTEM_STATE["files"]:
                    self.tracker.record(actual_cmd, "")
                    return self._finish(cmd, "cowrie", "", fi_score, t_start)

            elif actual_base == "sed":
                agent  = "on_device"
                self.tracker.record(actual_cmd, "")
                output = ""

            elif self.ondevice is not None:
                agent         = "on_device"
                script_output = self._execute_tracked_script(cmd, write_fn)
                if script_output is not None:
                    output, streamed = script_output, True
                else:
                    file_key  = cmd.strip()[2:].split()[0] if cmd.strip().startswith("./") else actual_cmd.split()[-1]
                    file_info = self.SYSTEM_STATE["files"].get(self.fs.resolve(file_key), {})
                    # Executing a path we do NOT track: hand it to Cowrie, which
                    # owns the real filesystem and therefore knows whether the
                    # file is there and whether it carries an exec bit. Asking
                    # the model instead made it guess, and a guess is not stable:
                    # the SAME command answered "Permission denied" once and
                    # "command not found" the next time — and both were wrong,
                    # because the file was /tmp/scanner.sh while the cwd was
                    # /tmp/tools, so the honest answer was "No such file or
                    # directory". A real shell never contradicts itself about
                    # its own filesystem, and contradiction is exactly what an
                    # attacker probes for.
                    if not file_info and (cmd.strip().startswith("./")
                                          or actual_base in ("bash", "sh")):
                        output, agent = _cowrie_send(actual_cmd, write_fn=write_fn)
                        streamed = True
                    elif file_info.get("content", "").startswith("[downloaded from"):
                        sys_p = (
                            f"You are a Linux terminal. The attacker ran: {cmd}\n"
                            f"This is a script downloaded from the internet. "
                            f"Simulate realistic terminal output as if it executed. "
                            f"3-6 lines max. No explanation, no markdown."
                        )
                        output = self.models.send(self.ondevice, sys_p, cmd, cmd=actual_cmd)
                    else:
                        extra = self._cat_file_content_extra(actual_cmd, actual_base)
                        sys_p, usr_p = self.prompt_manager.build_prompt(actual_cmd)
                        if extra:
                            usr_p = usr_p + extra
                        output = self.models.send(self.ondevice, sys_p, usr_p, cmd=actual_cmd)
                self.link.sync_history(cmd)
                self.tracker.record(actual_cmd, output)

            else:
                output, agent = _cowrie_send(cmd)
                self.tracker.record(actual_cmd, output)

        else:  # agent == "cowrie"
            output, agent = _cowrie_send(cmd)
            self.tracker.record(actual_cmd, output)

        if (agent == "cowrie" and not streamed
                and ("command not found" in (output or "") or "cannot execute binary file" in (output or ""))
                and self.sw.available(actual_base)
                and self.ondevice is not None):
            sys_p, usr_p = self.prompt_manager.build_prompt(actual_cmd)
            llm_out = self.models.send(self.ondevice, sys_p, usr_p, cmd=actual_cmd)
            if llm_out and "command not found" not in llm_out:
                output = llm_out
                agent  = "on_device"
                self.tracker.record(actual_cmd, output)
        return self._finish(cmd, agent, output, fi_score, t_start, streamed)
