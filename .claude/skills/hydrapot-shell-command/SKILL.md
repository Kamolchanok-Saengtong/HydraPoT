---
name: hydrapot-shell-command
description: Change how the fake shell answers a command in HydraPoT — make a command consistent with session state, fix a wrong answer, or change which agent answers it. Use when editing shell/session.py, shell/commands/rulecore.py, shell/commands/responders.py or routing.
---

# Changing how a command is answered

## Find where the command is answered today

Log in and run it, then see which agent answered it:

```bash
ssh -p 2223 root@127.0.0.1        # password admin
sqlite3 data/logs/hydrapot.db \
  "SELECT cmd, agent, fi_score FROM sessions ORDER BY id DESC LIMIT 5"
```

The dashboard's Live Feed shows the same. In code, follow
`shell/session.py` `_handle_one()` top to bottom; the first step that returns wins:

1. syntax that prints nothing (assignments, comments)
2. `rulecore.answer()` (`shell/commands/rulecore.py`) — anything answerable from the session's
   files, cwd, users, processes: ls, cat, stat, ps, cd, mkdir, history ...
   A command `foo` is the method `_cmd_foo`, found by name; it lives in the topic
   file under `shell/commands/rules/` (paths, file_info, file_edit, system, installed,
   identity, network, processes, environment). Add new ones there.
3. `responders` (`shell/commands/responders.py`) — answers with their own memory (systemctl, passwd)
4. `_reaches_a_model` — a command that is not installed gets `command not found`
5. routing — `core/router.py` `classify()` gives the FI score; the Honey Router or
   `routing.fi_routing` picks cowrie / on_device / cloud

## Pick the right place

- The answer follows from state (a file, a service, the cwd) → `rulecore` or
  `responders`, and record the change in the session state so later commands agree.
- The answer needs judgment or free text → leave it to the agents; improve the prompt
  in `prompt/` or the state passed to it instead.
- Cowrie must also see the change (a later command may reach Cowrie) → queue a
  replay with `rulecore._replay(...)`, as `_cmd_cd` does.

## Rules

- State lives in the session (`register`, `SYSTEM_STATE`), never in a module global.
- Facts come from the config (its host folder), the image snapshot or Cowrie's `fs.pickle`. Never
  hardcode a hostname, version or list of services.
- Match real bash/coreutils output exactly, including error wording: compare against
  a real Ubuntu container (`docker run --rm -it ubuntu:20.04`) when unsure.
- Never print a refusal or a Python traceback to the attacker.

## Check it

Restart `hp --run` and repeat the commands over SSH, including the follow-up that
would expose an inconsistency (stop then status, write then read, cd then pwd).
Also run a command that should NOT change, to see nothing else moved.
