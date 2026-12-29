---
name: hydrapot-setup
description: Install, configure, start, stop and troubleshoot HydraPoT (hp --init, Cowrie, Honey Router, hp --run, dashboard). Use when the user asks to set up, run, restart or fix a HydraPoT install.
---

# Setting up and running HydraPoT

Follow the README quick start. The order matters:

1. `python3.10 -m venv .venv && source .venv/bin/activate` — Python 3.10 or newer.
2. `pip install -e .`, plus only the extras in use: `[local-model]` compiles
   llama-cpp-python for GGUF models (skip it if the on-device agent is off or uses
   Ollama); `[router]` for `routing.mode: smart_router`; `[hf-model]` for a non-GGUF
   local model; `[all]` for everything.
3. `cp .env.example .env` and fill in only the keys needed:
   `CLOUD_AGENT_API_KEY` (cloud agent), `AI_API_KEY` (dashboard analyst),
   `HYDRAPOT_API_KEY` (locks the REST API; unset means open).
4. `hp --init` — writes the operator's own config into `config/local/` (or `config.yaml` if that older single file exists). It keeps comments and the OS read from the image.
5. `docker compose up -d cowrie` (or `docker-compose`). Start **only** cowrie; the
   other compose services are for a containerised deployment.
6. `hp --router` — train and approve a policy. Needed only for `routing.mode: smart_router`.
   With `user_control`, `routing.fi_routing` maps each FI score 0–4 to an agent.
7. `hp --run` — the honeypot. `cli/preflight.py` stops it early with fixes if
   something is missing; read that message, it names the fix.
8. `hp --dashboard-passwd`, then `hp --dashboard` → https://localhost:8443.
   `hp --dashboard-stop` stops it. Logs: `data/dashboard.log`.

## Restarting after a code change

- Honeypot: stop the `hp --run` process and start it again. Check no attacker is
  connected first: `ss -tn state established '( sport = :2223 )'`.
- Dashboard: `hp --dashboard-stop && hp --dashboard`.
- Changed the fake machine (its host folder)? `hp --run` rebuilds Cowrie's files when
  the machine changes; then `docker compose up -d --force-recreate cowrie`.

## Common problems

| Symptom | Fix |
|---|---|
| `editable mode requires setup.py` | the venv is Python 3.8/3.9; rebuild it with 3.10+ |
| preflight: llama-cpp-python missing | `pip install -e ".[local-model]"` |
| preflight: no cloud key | set `CLOUD_AGENT_API_KEY` in `.env`, or `agents.cloud.enabled: false` |
| preflight: router not approved | `hp --router`, or switch to `routing.mode: user_control` |
| dashboard refuses to start | install Caddy, and create a login with `hp --dashboard-passwd` |
| your own test sessions missing on the dashboard | `dashboard.show_private_sources: true` |
| health says degraded | `curl -k https://localhost:8443/api/v1/health` lists the component and why |
