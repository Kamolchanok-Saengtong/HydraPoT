"""shell/agents/ -- handing a command to Cowrie or a model, and checking what comes back.

    needs_model.py  does this command need a model at all, given this session's state
    gate.py         the consistency gate every model answer passes before the attacker sees it
    cowrie_link.py  the Cowrie container: sync, send, survive a reconnect
    telemetry.py    writing down what happened
"""
