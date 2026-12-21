"""shell/commands/ -- answering a command line without a model.

    rulecore.py    commands answered from the session's state (ls, cat, ps, stat, ...)
    rules/         rulecore's commands, one file per topic (a command `foo` is `_cmd_foo`)
    responders.py  other model-free answers (systemctl, passwd, wget transcript)
    compound.py    splitting `a && b ; c` into the commands bash would run
    pipeline.py    the filters after a `|`
    execution.py   running a file the attacker wrote
    syntax.py      lines bash would reject before running anything
    screen.py      full-screen programs (top, watch)
    git_clone.py   `git clone` of a real public repository
"""
