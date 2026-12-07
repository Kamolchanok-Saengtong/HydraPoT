---
name: hydrapot-verify
description: Verify a HydraPoT change before calling it done — compile, dependency check, dashboard boot, end-to-end SSH attack. Use before committing or when the user asks whether something works.
---

# Verifying a change

Run what CI runs, then check the behaviour for real. A change is done when it has
been seen working end to end, not when it compiles.

1. **Compile:** `python -m compileall -q .`
2. **Imports declared:** `pip install deptry && deptry .` — every third-party import
   must be in `pyproject.toml` `dependencies` (a transitive one is not enough).
3. **Dashboard boots:** `hp --dashboard`, then
   `curl -k https://localhost:8443/api/v1/health`, then `hp --dashboard-stop`.
4. **Honeypot end to end:** with `hp --run` up,
   `python .github/workflows/e2e_attack.py 2223` logs in over SSH and checks a few
   answers. For your own change, log in (`ssh -p 2223 root@127.0.0.1`, password
   `admin`) and type the commands an attacker would, including the follow-up that
   would catch an inconsistency.
5. **Restart what you changed:** a running `hp --run` or dashboard keeps the old code.

CI (`.github/workflows/ci.yml`) also runs a `first-run` job: a clean runner,
Docker Compose v2, no GPU and no model, Cowrie only, plus the SSH attack.
`dependencies.yml` runs deptry.

Report honestly: say what was checked, what failed, and what was not checked.
