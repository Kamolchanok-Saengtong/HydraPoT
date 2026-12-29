"""
shell/session_steps/routing.py -- Step 5: which agent answers, after the safety rules.

A mixin of shell.session.Session: every name it uses is the session's own.
"""
from core.router import classify
from shell.machine.software import COMMAND_WORD, bash_words


class RoutingSteps:
    def _reaches_a_model(self, needs_llm, base, lookup_base, cmd) -> bool:
        """Is the first word a real command? If not, no model is ever asked.

        Checked BEFORE the answer is routed, so it holds whichever router picked
        the agent (FI table or learned policy) and whatever the FI band said.
        Only ~15% of a session's traffic gets past here.

        False -> the caller answers "command not found" and stops.

        Real here means: provided by the box (base, pre-installed or installed),
        a bash builtin or keyword, a path, or not a command word at all (syntax,
        flags), which this check leaves to the shell handling below.
        """
        if needs_llm or self.sw.available(lookup_base):
            return True
        if not base or base in bash_words() or not COMMAND_WORD.match(base):
            return True
        return cmd.startswith(("./", "apt", "dpkg"))      # Cowrie owns these

    def _routes_to_cloud(self, t) -> bool:
        """Does this command's routing send it to the CLOUD agent?

        The local handlers for chmod/passwd/useradd exist to stop the weaker
        agents hallucinating, but they also fired for commands the router meant
        for cloud. Measured on the same 175 FI4 commands: cloud 0.975 vs these
        rules 0.919 BERTScore (cloud better on 38, worse on 0), so for
        cloud-routed commands the rules are skipped.
        """
        if t.force is not None:
            return t.force == "cloud"
        # Only when cloud can answer. Cloud off, the command fell to Cowrie, whose
        # useradd asks for a password and hung the session.
        if self.cloud is None or not self.config.agents.cloud.enabled \
                or not getattr(self.cloud, "available", True):
            return False
        # Obfuscation no longer forces cloud — route by FI band (see
        # core.router.classify). Keeps harmless low-FI obfuscation cheap.
        try:
            return str(self.config.routing.fi_routing.get(t.fi)) == "cloud"
        except Exception:
            return False

    def _route(self, t, tracked_path):
        """-> (agent, needs_llm): who should answer, after the safety rules."""
        cmd, actual_cmd, actual_base, lookup_base = t.cmd, t.actual, t.base, t.lookup
        # ── Route using classify() from router.py ─────────────────────────
        # classify() returns 'cowrie', 'on_device', or 'cloud'
        # routing.needs_llm() is still used for context-aware dispatch within
        # the on_device branch (file content injection, script execution, etc.)
        needs_llm = self.routing.needs_llm(cmd, lookup_base)
        # actual_cmd, NOT cmd: every other check in handle() uses the form with
        # `sudo ` removed, and routing has to agree with them. It did not, and
        # the prefix alone decided the answerer:
        #
        #   notarealcmd       -> _base_cmd "notarealcmd" -> cowrie
        #                        -> "command not found", no prompt ever built
        #   sudo notarealcmd  -> _base_cmd "sudo" -> misses COWRIE_AUTHORITATIVE,
        #                        falls to the FI band, where FI_RULES treats a
        #                        leading `sudo` as elevation -> on_device
        #
        # So `sudo <anything>` walked past the command-not-found guard and got a
        # prompt built for it. The attacker is already root here, so `sudo X` IS
        # `X` (base_prompt.txt rule 2b) and routing it as X is also the correct
        # answer, not just the safe one.
        agent     = classify(actual_cmd, self.session)

        if tracked_path and agent == "cowrie":
            agent      = "on_device"
            needs_llm  = True   # forces it into the on_device branch below

        # Inverse of the rule above: a file Cowrie downloaded is Cowrie's, and
        # only Cowrie can read or mutate it truthfully. Without this `rm f`
        # (FI 4 -> on_device) invented "No such file or directory" for a file
        # `cat f` then printed in full — a contradiction in two commands.
        if self.fs.cowrie_owned(actual_cmd) and self.config.agents.cowrie.enabled:
            agent     = "cowrie"
            needs_llm = False

        # Cowrie already known dead — do not send anything else its way. The
        # command that discovered the failure degrades inside _cowrie_send();
        # every command after it is routed correctly from the start.
        if agent == "cowrie" and not getattr(self.cowrie, "available", True):
            agent     = "on_device"
            needs_llm = True
        # Cowrie's own `find` walks its whole 29k-entry tree on the reactor thread;
        # one `find / -name X` froze the container. The rule core answers the
        # common shapes; the rest go to a model (and the gate), never to Cowrie.
        if actual_base == "find" and agent == "cowrie":
            agent, needs_llm = "on_device", True

        # Out of cloud budget: answered as if the cloud model were off.
        if agent == "cloud" and t.force is None and not self.budget.allows():
            if self.ondevice is not None:
                agent, needs_llm = "on_device", True
            else:
                agent, needs_llm = "cowrie", False

        return agent, needs_llm
