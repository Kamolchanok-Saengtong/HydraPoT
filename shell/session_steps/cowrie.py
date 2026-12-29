"""
shell/session_steps/cowrie.py -- Talking to the Cowrie container, and what to do when it is gone.

A mixin of shell.session.Session: every name it uses is the session's own.
"""
from shell.commands.expansion import expand_for_cowrie
from shell.commands.responders import unit_facts


class CowrieSteps:
    def _cowrie_dir_exists(self, path: str) -> bool:
        """Does Cowrie know this directory? `cd X && pwd` prints the new path
        only when the cd worked, so its output is the test."""
        try:
            self.link.catch_up()             # a lazy Cowrie logs in with what was synced so far
            out, _ = self.cowrie.send(f"cd {path} && pwd")
        except Exception:
            return False
        return bool(out and path in out)

    def _unit_facts(self):
        if not self._units:
            self._units.append(unit_facts(self.profile.children, self.processes))
        return self._units[0]

    def _answer_without_cowrie(self, cmd_text: str):
        """What to say when the container is gone. Passed to CowrieLink rather
        than imported there, so shell/ never depends on an agent."""
        if self.ondevice is None and self.cloud is None:
            return "", "on_device"
        if self.ondevice is None:            # on_device disabled: the cloud model covers
            if not self.budget.allows():
                return "", "cowrie"     # nobody could answer; the cloud model was not asked
            sys_p, usr_p = self.prompt_manager.build_cloud_prompt(cmd_text)
            return self.models.send(self.cloud, sys_p, usr_p, record_usage=False), "cloud"
        sys_p, usr_p = self.prompt_manager.build_prompt(cmd_text)
        return self.models.send(self.ondevice, sys_p, usr_p, record_usage=False), "on_device"

    def _count_degradation(self):
        """One tick per Cowrie outage that a model had to cover.

        Only counted when store="sqlite" -- an experiment run writing JSONL
        must not add its harness outages to the production sensor's numbers.
        """
        if self.store != "sqlite":
            return
        from core import storage
        storage.bump_counter("cowrie_fallback", instance=self.INSTANCE)

    def _cowrie_sender(self, t):
        def _cowrie_send(cmd_text: str, write_fn=None):
            # actual_cmd for the fallback: Cowrie runs what was typed, the model
            # is prompted with the normalised form. See CowrieLink.send.
            # Cowrie's shell keeps no variables, so the session's are written in.
            return self.link.send(expand_for_cowrie(cmd_text, self.rulecore.expansion),
                             write_fn, fallback_cmd=t.actual)
        return _cowrie_send
