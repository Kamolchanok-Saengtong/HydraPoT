"""shell/state/ -- what the fake box remembers during one session.

    register.py   the System State Register: every change, checked and logged
    world.py      the facts the register holds, and when a set of them is consistent
    tracker.py    what changed after a command ran
    fakefs.py     paths, owners, permissions, file content
    procfs.py     /proc and other paths generated on demand
    profile.py    the operator's filesystem design, loaded lazily
    restore.py    a returning attacker's files, history and logins from earlier visits
"""
