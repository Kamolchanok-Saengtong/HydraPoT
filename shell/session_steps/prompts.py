"""
shell/session_steps/prompts.py -- What a model is sent: its prompt, files it reads, scripts it runs.

A mixin of shell.session.Session: every name it uses is the session's own.
"""
import time
from agent_manager.static_handler import dispatch_static, is_static
from shell.machine import netsim


class PromptSteps:
    def _cat_file_content_extra(self, actual_cmd: str, actual_base: str) -> str:
        """For `cat <file>`, inject content for virtual files only (/etc/passwd,
        /etc/shadow — synthetic, generated content that SRi's per-file loop in
        prompt_manager.py never sees, since that loop only iterates
        SYSTEM_STATE['files']). Any regular tracked file is ALREADY covered by
        SRi with correctly hex-decoded content — re-injecting it here from
        fs.virtual_file()'s raw (undecoded) fallback would just contradict SRi's
        clean version with a second, worse-quality copy of the same file."""
        extra = ""
        if actual_base == "cat":
            for p in actual_cmd.split()[1:]:
                if p.startswith("-") or p.startswith("|"):
                    continue
                if self.fs.is_virtual(p):
                    content = self.fs.virtual_file(p)
                    if content:
                        extra += f"\nFILE CONTENT of {p}:\n{content}\n"
        return extra

    def _build_agent_prompt(self, agent: str, actual_cmd: str, actual_base: str):
        """The prompt an LLM agent is actually sent: SRi prompt + virtual-file
        extra. THE one place that assembles it.

        Exported as handle.build_agent_prompt so Part A's standalone arm sends
        production's prompt instead of a reconstruction of it. Rebuilding it
        outside the pipeline is how that baseline went wrong three times
        (missing builtins, missing users, missing the SRi block), each time
        turning an architecture measurement into a prompt-size measurement.
        """
        if agent == "cloud":
            sys_p, usr_p = self.prompt_manager.build_cloud_prompt(actual_cmd)
        else:
            sys_p, usr_p = self.prompt_manager.build_prompt(actual_cmd)
        return sys_p, usr_p + self._cat_file_content_extra(actual_cmd, actual_base)

    def _netsim_answer(self, cmd_text: str, base: str, write):
        return netsim.answer(cmd_text, base, write, self.register.session("local_ip"), self.config)

    def _materialize(self, cmd_text: str) -> None:
        """Alg. 1 line 10: complete never-seen paths a read touches."""
        parts = cmd_text.split()
        if not parts or parts[0] not in self._READERS or set(cmd_text) & set("|;<>`$"):
            return
        args = [a for a in parts[1:] if not a.startswith("-")]
        if parts[0] == "grep":
            args = args[1:]                  # the first operand is the pattern
        for arg in args:
            self.materializer.ensure(self.fs.resolve(arg))

    def _execute_tracked_script(self, cmd: str, write_fn):
        parts = cmd.strip().split()
        if cmd.strip().startswith("./"):
            script = cmd.strip()[2:].split()[0]
        elif parts[0] in ("bash", "sh") and len(parts) > 1:
            script = parts[1]
        else:
            return None
        file_info = self.SYSTEM_STATE["files"].get(self.fs.resolve(script), {})
        content   = file_info.get("content", "")
        if not content or content.startswith("[downloaded from"):
            return None
        combined = ""
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            line_base = line.split()[0]
            if is_static(line):
                combined += dispatch_static(line, write_fn) + "\n"
            elif line_base == "echo":
                arg = line[5:].strip().strip('"').strip("'")
                combined += arg + "\n"
                write_fn(arg + "\r\n")
            elif self.ondevice is not None:
                sys_p, usr_p = self.prompt_manager.build_prompt(line)
                out = self.models.send(self.ondevice, sys_p, usr_p, record_usage=False)
                if out:
                    combined += out + "\n"
            time.sleep(0.1)
        return combined.strip()
