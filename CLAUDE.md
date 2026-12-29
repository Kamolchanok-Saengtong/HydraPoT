# HydraPoT — notes for coding agents

HydraPoT is an SSH honeypot. Each command an attacker types goes to one of three
agents: **Cowrie** (a real emulated shell in Docker), an **on-device** LLM, or a
**cloud** LLM. Session state is kept between commands so the fake machine never
contradicts itself. The dashboard (HydraSentinel) shows what attackers did.

Read `README.md` for the user-facing setup. This file is how the code fits.

## Run it

```bash
python3.10 -m venv .venv && source .venv/bin/activate   # Python 3.10 to 3.13 (3.14 is not supported yet)
pip install -e ".[local-model]"     # base install is Cowrie+cloud+dashboard; extras: local-model, router, hf-model, nemo, all
cp .env.example .env                 # API keys go here, never in the config
hp --init                            # wizard -> config/local/
docker compose up -d cowrie          # or docker-compose; start Cowrie only
hp --router                          # train + approve the Honey Router (smart_router mode)
hp --run                             # honeypot on honeypot.port (2223)
cd hydrasentinel/web && npm ci && npm run build && cd -   # the dashboard's static files
hp --dashboard-passwd && hp --dashboard   # https://localhost:8443
```

`hp --run` runs `cli/preflight.py` first and refuses to start with a list of
fixes when something is missing (router not approved, llama-cpp missing, no
cloud key, Ollama down).

## Where things are

| Path | What it is |
|---|---|
| `cli/hp.py` | the `hp` command; `cli/setup_wizard.py` is `hp --init`, its screens in `cli/wizard/` |
| `main.py` | `hp --run`: loads config, agents, starts Cowrie and the SSH server |
| `core/ssh_server.py` | asyncssh server; one command handler per connection |
| `shell/session.py` | **the command pipeline** — wires one session together and dispatches each command; its steps are in `shell/session_steps/` |
| `shell/session_setup.py` | builds the per-session objects (register, software, prompt manager, rule core) |
| `shell/commands/rulecore.py` | commands answered from the session's world-state (ls, cat, ps, stat, cd ...) |
| `shell/commands/rules/` | `RuleCore`'s commands, one mixin per topic: paths, file_info, file_edit, system, installed, identity, network, processes, environment |
| `shell/commands/responders.py` | other answers made without a model (systemctl, passwd, wget transcript) |
| `shell/state/register.py`, `shell/state/world.py` | per-session state: files, cwd, users, services |
| `shell/agents/needs_model.py` | does a command need a model at all |
| `core/router.py` | `classify()` — the FI score 0–4 for a command |
| `honeyrouter/` | the trained Honey Router (`routing.mode: smart_router`) |
| `agent_manager/` | the three agents: `cowrie_agent.py`, `ondevice_agent.py`, `cloud_agent.py` |
| `prompt/` | prompt building for the model agents |
| `guardrail/` | prompt-injection guardrail: detector, sanitizer, isolation, output validator |
| `plugins/cowrie_fs.py` | builds Cowrie's filesystem and identity from the config's host |
| `core/snapshot.py`, `plugins/image_snapshot.py` | the OS identity read from the real Docker image |
| `core/storage/` | SQLite, one module per table: commands, auth, alerts, health, browse, retention |
| `api/` | FastAPI REST API (`/api/v1`) and the AI analyst |
| `hydrasentinel/` | the dashboard's Python side: operator login (`auth.py`, `login_page.py`), cached data (`data.py`) |
| `hydrasentinel/web/` | the dashboard itself: Next.js, a static export served at `/` (see its `README.md`); `PRODUCT.md` is who it is for |
| `threat_intel/` | MITRE ATT&CK mapping, IOC extraction (`ioc_extractor.py`, parts in `ioc/`), detections, alert sweeper |
| `config/` | the single source of truth: `hydrapot.yaml` (behaviour) and `machine/` (the host it mimics) is the template in git; `config/local/` is the operator's own, never committed. `core/config_loader.py` `read_raw()` merges them (an old single `config.yaml` wins when present) |

## How a command is answered

`shell/session.py` `Session.handle()` splits `a && b; c` and runs each part through
`_handle_one()`. In order, each step can answer and stop:

1. shell syntax that prints nothing (assignments, comments)
2. answers from state: `rulecore.answer()`, `responders` (cd, systemctl, ...)
3. `_reaches_a_model` — unknown commands get `command not found` with no prompt built
4. routing: the Honey Router or `routing.fi_routing` picks cowrie / on_device / cloud
5. model answers are validated; a persona break is re-rolled once, then Cowrie answers

`_finish()` logs every command with the agent that would have answered it.

## Rules this codebase follows

- **The machine comes from config and the image, never from the host.** Hostname,
  kernel, hardware, users, packages, services: read them from the config,
  `core.snapshot`, or Cowrie's `fs.pickle`. Never hardcode them and never read
  the Docker host's own values.
- **Per-session state.** Each SSH connection has its own state. Never keep
  attacker-visible state in a module global.
- **Derive, don't list.** Decide behaviour from a mechanism (a unit file exists,
  a process runs) rather than a hand-written list of names.
- **Never refuse.** The attacker must never see an AI refusal or a Python error.
  Fall back to Cowrie or a bash-style error instead.
- **Comments:** short, and say WHY, not what the code does.
- **Commits:** one change per commit, short message.

## Checking a change

- `python -m compileall -q .` and `deptry .` (CI runs both; every import must be declared in `pyproject.toml`)
- `python -m pytest tests -q`: the fake shell's golden answers and the dashboard API
- `hydrasentinel/web/`: `npm run typecheck && npm run build`
- `.github/workflows/ci.yml` `first-run` job: Cowrie-only honeypot plus an SSH attack
  (`.github/workflows/e2e_attack.py PORT` works against any running honeypot)
- For shell behaviour, log in for real: `ssh -p 2223 root@127.0.0.1` (password `admin`)
  and type the commands. A restart of `hp --run` is needed to load code changes.

Task-specific guides are in `.claude/skills/`.
