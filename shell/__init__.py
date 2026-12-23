"""
shell/ -- how HydraPoT's fake Linux box behaves.

    session.py        one SSH session: wires everything below together and dispatches each command
    session_setup.py  builds the per-session objects session.py wires together
    state/       what the box remembers (files, cwd, users, what changed)
    machine/     what the box is (hardware, GPUs, network, installed software)
    commands/    answers computed without a model (ls, ps, pipes, top, ...)
    agents/      handing off to Cowrie or a model, and gating what comes back

Each sub-package's __init__.py lists its files.

PER-SESSION, NOT GLOBAL. Each SSH session owns its own SYSTEM_STATE, so these
are objects constructed per session rather than module-level functions reading a
shared dict. Two attackers must never see each other's files.

Not the same thing as agent_manager/ -- that is who ANSWERS (cowrie, on_device,
cloud). This is what the answer has to be consistent with.
"""
from shell.state.fakefs import FakeFS, mode_to_perms
from shell.machine.software import Software
from shell.state.tracker import StateTracker
from shell.commands.responders import Responders
from shell.agents.cowrie_link import CowrieLink

__all__ = ["FakeFS", "mode_to_perms", "Software", "StateTracker",
           "Responders", "CowrieLink"]
