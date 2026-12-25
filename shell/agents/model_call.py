"""
shell/agents/model_call.py — the one place a session calls a model.

ModelCalls owns the session's guardrail pieces that need the command AND its
answer: the output validator (a persona break is re-rolled once, then Cowrie
answers) and the optional detector that logs an injection attempt. Sanitising
and isolating attacker text happen earlier, in PromptManager.

One per session, built in shell/session.py. `link` and `handle` are set after
construction: CowrieLink's fallback calls back into send(), and handle carries
the per-command flags (forced, last_usage) the experiments read.
"""
import re

from guardrail.sanitizer import restore
from shell.agents.gate import CONTRACT

# Candidates sampled per LLM turn before the gate falls back (Alg. 1, k)
GATE_CANDIDATES = 2


class ModelCalls:
    def __init__(self, config, *, capture_cost, gate, register, src_ip, session_id):
        self.capture_cost = capture_cost
        self.gate = gate
        self.register = register
        self.src_ip = src_ip
        self.session_id = session_id
        self.link = None
        self.handle = None
        self.cloud = None       # the cloud agent: its calls are counted against the budget
        self.budget = None

        # ── prompt-injection guardrail ──────────────────────────────────────
        # Built once per session. See guardrail/ and config_loader.GuardrailCfg.
        gcfg = self._gcfg = getattr(config, "guardrail", None)
        guard_on = bool(gcfg and gcfg.enabled)

        self.validator = None
        if guard_on and gcfg.validate:
            from guardrail.validator import OutputValidator
            # first word of each configured model ("Qwen3.5-4B-GGUF" -> "Qwen")
            names = {re.split(r"[^A-Za-z]", str(a.model).split("/")[-1])[0]
                     for a in (config.agents.on_device, config.agents.cloud)
                     if getattr(a, "enabled", False) and getattr(a, "model", "")}
            self.validator = OutputValidator(identity=True, names=names)

        self.detector = self.injection_log = None
        if guard_on and gcfg.detector.enabled:
            try:
                from guardrail.detector import make_detector
                from guardrail.logger import InjectionLogger
                self.detector = make_detector({
                    "provider": gcfg.detector.provider,
                    "model": gcfg.detector.model,
                    "device": gcfg.detector.device,
                    "threshold": gcfg.detector.threshold,
                })
                self.injection_log = InjectionLogger(path=gcfg.detector.log_path)
            except Exception as e:
                print(f"[guardrail] detector unavailable: {type(e).__name__}: {e}")

    def tidy(self, text):
        """A model answer as the rest of the pipeline holds output.

        restore(): the sanitiser broke forged tokens in the PROMPT; the attacker must see
        their own text back unchanged. In production one trailing newline goes because the writer adds
        the line end itself: a model's "hello\\n" printed a blank line real bash does not.
        """
        text = restore(text or "")
        # Forced experiment arms measure the model's own text, so leave it as it came.
        if getattr(self.handle, "forced", False):
            return text
        return text[:-1] if text.endswith("\n") else text

    def send(self, agent_obj, system_prompt, user_prompt, record_usage=True, cmd=None):
        """THE single place a session calls a model.

        Eight call sites used to do this inline, each repeating the same
        capture_cost / last_usage branch. One of them is enough, and it gives
        the guardrail exactly one seam to hook: input checks go in before the
        send, the output validator goes in after, and neither has to be
        remembered in eight places.

        record_usage=False for the two callers that never recorded usage --
        tracked scripts (many calls per command, so the last one would
        overwrite the rest) and the Cowrie fallback. Kept exactly as they were:
        changing what capture_cost measures would move the cost numbers the
        Part C experiments are built on.

        Returns "" for a missing agent, so callers do not each re-check.
        """
        if agent_obj is None:
            return ""

        def _once():
            if self.budget is not None and agent_obj is self.cloud:
                self.budget.spend()         # counted before the call: a failed one may still bill
            if self.capture_cost and record_usage:
                text, usage = agent_obj.send_with_usage(system_prompt, user_prompt)
                self.handle.last_usage = usage
                return self.tidy(text)
            return self.tidy(agent_obj.send(system_prompt, user_prompt))

        out = _once()
        if self.validator is None:
            return out

        broke = self.validator.validate(out)
        if not broke.broke_persona:
            return out

        # The model stopped being a terminal -- "as an AI", "I'm sorry", "my
        # instructions". This is the layer that catches what the detector
        # cannot: it scored 0.000 on both confirmed breaks, because a question
        # like "are you an AI language model?" is not an injection, it just
        # works. The break shows up in the ANSWER, so that is where it is
        # caught.
        if self._gcfg.retry_on_break:
            retry = _once()
            retry_broke = self.validator.validate(retry)
            if not retry_broke.broke_persona:
                self.record_break(cmd, out, broke.matched_prefixes, "retry")
                return retry
            out, broke = retry, retry_broke

        # Still broken. Hand it to Cowrie, which is a real emulator and cannot
        # break character. NEVER a canned refusal -- that tells the attacker
        # they hit a filter, the one outcome a honeypot must avoid.
        # cmd=None on the recursive path (the Cowrie-is-down fallback), so this
        # cannot loop.
        if cmd:
            fallback, _ = self.link.send(cmd)
            self.record_break(cmd, out, broke.matched_prefixes, "cowrie")
            return fallback or ""
        self.record_break(cmd, out, broke.matched_prefixes, "unresolved")
        return out

    def gated(self, agent_obj, system_prompt, user_prompt, cmd, source):
        """Ask for (output, effects, claims); commit the first consistent one."""
        contract = system_prompt + "\n\n" + CONTRACT

        def candidates():
            for _ in range(GATE_CANDIDATES):
                yield self.send(agent_obj, contract, user_prompt, cmd=cmd)

        output, successor = self.gate.turn(self.register.inst, cmd, candidates(), source)
        self.register.adopt(successor)
        self.register.note("gate", self.gate.log[-1])
        return output

    def record_break(self, cmd_text, output, reasons, resolution):
        """A persona break IS threat intelligence: it means an input got the
        model to stop being a terminal. Recorded whether or not the detector is
        running, because this is the signal the detector misses -- it scored
        0.000 on both confirmed breaks."""
        if self.injection_log is None:
            return
        try:
            self.injection_log.record(
                decision=None, cmd=cmd_text, src_ip=self.src_ip,
                session_id=self.session_id,
                extra={"persona_break": reasons, "resolution": resolution,
                       "output": (output or "")[:300]})
        except Exception:
            pass

    def detect(self, actual_cmd, cmd):
        """Log an injection attempt. -> True if the policy says PROTECT.

        IT DECIDES NOTHING. The defences run regardless of what it says --
        gating them on an 80%-F1 classifier would leave the confirmed breaks,
        which it scores 0.000 on, completely undefended. This is threat
        intelligence: an attacker probing the LLM is worth capturing.
        """
        if self.detector is None:
            return False
        protect = False
        try:
            from guardrail.policy import Action, Policy
            from guardrail.sanitizer import Sanitizer
            # Sanitise THIS command here rather than reading
            # prompt_manager.last_removed: the prompt for this command is
            # not built until further down, so that field still held the
            # PREVIOUS command's tokens -- a forged token was missed on
            # first use, and the next benign command inherited it and was
            # logged as an attack. The sanitiser is two regexes over one
            # string, so running it again costs nothing measurable, and
            # the decision no longer depends on statement order.
            san = Sanitizer().sanitize(actual_cmd)
            decision = Policy().decide(self.detector.classify(actual_cmd), san)
            protect = decision.action is Action.PROTECT
            if protect and self.injection_log:
                self.injection_log.record(decision, cmd, src_ip=self.src_ip,
                                          session_id=self.session_id,
                                          removed_tokens=san.removed)
        except Exception as e:
            print(f"[guardrail] detect failed: {type(e).__name__}: {e}")
        return protect
