<p align="center">
  <img src="assets/readme/banner.svg" alt="HydraPoT: a pixel honey jar and the project name" width="900">
</p>

<p align="center">
  <a href="https://hydrapot.vercel.app/page.html"><img src="https://img.shields.io/badge/LIVE%20DEMO-hydrapot.vercel.app-F6C84C?style=for-the-badge&labelColor=1A1410" alt="Live demo"></a>
  <a href="https://doi.org/10.1145/3858062.3858400"><img src="https://img.shields.io/badge/PAPER-AINTEC%202026-F0768F?style=for-the-badge&labelColor=1A1410" alt="Paper: AINTEC 2026"></a>
  <a href="#quick-start"><img src="https://img.shields.io/badge/QUICK%20START-6%20steps-7DDBA8?style=for-the-badge&labelColor=1A1410" alt="Quick start"></a>
</p>

<p align="center">
  <a href="https://github.com/Kamolchanok-Saengtong/HydraPoT/actions/workflows/ci.yml"><img src="https://github.com/Kamolchanok-Saengtong/HydraPoT/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Kamolchanok-Saengtong/HydraPoT/actions/workflows/dependencies.yml"><img src="https://github.com/Kamolchanok-Saengtong/HydraPoT/actions/workflows/dependencies.yml/badge.svg?branch=main" alt="Dependencies"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.10%E2%80%933.13-3776AB?logo=python&logoColor=white" alt="Python 3.10-3.13"></a>
  <a href="https://hub.docker.com/r/cowrie/cowrie"><img src="https://img.shields.io/badge/Docker-for%20Cowrie-2496ED?logo=docker&logoColor=white" alt="Docker"></a>
  <a href="https://github.com/cowrie/cowrie"><img src="https://img.shields.io/badge/Cowrie-honeypot-8A5A00" alt="Cowrie"></a>
  <a href="https://github.com/NVIDIA/NeMo-Guardrails"><img src="https://img.shields.io/badge/NVIDIA-NeMo%20Guardrails-76B900?logo=nvidia&logoColor=white" alt="NVIDIA NeMo Guardrails"></a>
  <a href="https://attack.mitre.org/"><img src="https://img.shields.io/badge/MITRE-ATT%26CK-C8102E" alt="MITRE ATT&CK"></a>
  <a href="./license"><img src="https://img.shields.io/badge/license-MIT-F6C84C" alt="MIT license"></a>
  <img src="https://img.shields.io/github/last-commit/Kamolchanok-Saengtong/HydraPoT?color=E4DCF8" alt="Last commit">
</p>

**HydraPoT** is an SSH honeypot with three responders: [Cowrie](https://github.com/cowrie/cowrie) (static), a local LLM
and a cloud LLM. Each attacker command goes to the one that fits it, so easy
commands stay cheap and only hard ones reach a paid model. All three share one
session state, so the attacker sees one consistent machine.

> **Published** at the 21st Asian Internet Engineering Conference (AINTEC 2026),
> pages 121–130. [doi.org/10.1145/3858062.3858400](https://doi.org/10.1145/3858062.3858400) · [How to cite](#cite)

## What you get

| Feature | What it does |
|---|---|
| **Honey Router** | A trained router picks Cowrie, the local LLM or the cloud LLM for each command. You choose the cost dial. |
| **One consistent machine** | Every responder reads and writes the same session state. |
| **Prompt-injection guardrail** | Attacker text is sanitised and fenced. NVIDIA NeMo Guardrails flags injection attempts. |
| **Threat intelligence** | IOC extraction, MITRE ATT&CK mapping, detection rules and alerts. |
| **HydraSentinel dashboard** | Sessions, sources, a world map, an SQL console and an AI analyst, over HTTPS with a login. |
| **REST API + WebSocket** | 16 read-only endpoints under `/api/v1`, live events on `/ws/events`. |

## Quick start

**With Docker, one command** (no Python or Node needed):

```bash
git clone https://github.com/Kamolchanok-Saengtong/HydraPoT.git && cd HydraPoT
docker compose up -d
docker compose logs dashboard | grep -A4 "first sign-in"   # your dashboard login
```

SSH honeypot on port 2223, dashboard at https://localhost. Cowrie answers until you add a
cloud key to `.env`. More in [docker/README.md](docker/README.md).

**From source**, to change the code or run the models:

<p align="center">
  <img src="assets/readme/quickstart.svg" alt="Quick start commands" width="760">
</p>

```bash
git clone https://github.com/Kamolchanok-Saengtong/HydraPoT.git
cd HydraPoT
python3.10 -m venv .venv && source .venv/bin/activate   # Python 3.10 to 3.13 (3.14 is not supported yet)
pip install -e .                  # Cowrie, the cloud model, the dashboard; extras below

hp --init                # 1. answer a few questions; writes your config to config/local/
docker-compose up -d cowrie   # 2. start Cowrie only (Compose v2: docker compose up -d cowrie)
hp --router              # 3. train the router once (needs ".[router]"), then approve a cost setting (skip with Cowrie only, or routing.mode: user_control)
hp --run                 # 4. start the honeypot
(cd hydrasentinel/web && npm ci && npm run build)   # 5. build the dashboard (Node.js 20 or later)
hp --dashboard-passwd    # 6. make your dashboard login
hp --dashboard           # 7. open https://localhost:8443
```

The dashboard is a Next.js app built to static files, so nothing but `hp --dashboard`
runs in production. See `hydrasentinel/web/README.md`.

Then attack it yourself: `ssh root@127.0.0.1 -p 2223`. The dashboard hides loopback and
private addresses as test traffic; set `dashboard.show_private_sources: true` to see your own sessions.

> With two or more agents on and `routing.mode: smart_router`, `hp --run` will not start until
> step 3 is done, and it tells you so. Cowrie only, or `user_control` (a fixed FI-score table), needs no training.
> Put your API keys in `.env` first: `cp .env.example .env` ([details](#configuration)).

**Requirements:** Python 3.10 to 3.13, Docker for Cowrie, and
[Caddy](https://caddyserver.com/docs/install) and Node.js 20+ (to build it once) for the dashboard. The local model and the
cloud model are each optional.

## Honey Router

`hp --router` opens a menu:

| Option | What it does |
|---|---|
| **Train all phases** | Learns the router from the recorded benchmark (about 2 minutes), then shows what each cost setting (omega) costs. You approve one. |
| **Add or switch a model** | Puts a new model in a slot. HydraPoT picks 60 prompts where the current agents disagree most, runs the new model on them, scores the answers and retrains. |
| **Review a trained policy** | Sweeps the cost dial and compares it with the baselines. |

Prefer fixed rules? Set `routing.mode: user_control` and map each command score
(0–4) to an agent yourself. No training needed:

```yaml
routing:
  mode: user_control
  fi_routing: {0: cowrie, 1: cowrie, 2: on_device, 3: on_device, 4: cloud}
  fallback: cowrie
```

## Commands

`hp` takes one flag at a time.

| Command | What it does |
|---|---|
| `hp --init` | Setup wizard |
| `hp --run` | Start the honeypot (`--host`, `--port` override the config) |
| `hp --router` | Train, review or add a model to the Honey Router |
| `hp --dashboard` | Start the dashboard in the background (`--foreground` to keep it in the terminal) |
| `hp --dashboard-stop` | Stop the dashboard |
| `hp --dashboard-passwd` | Create or change the dashboard login |
| `hp --dashboard-invite NAME` | Make an invite link (`anyone` for a shared one; `--invite-hours`, `--invite-uses`) |
| `hp --dashboard-promote NAME` | Make an account an admin |
| `hp --config` | Show the active configuration |
| `hp --version` | Show the version |

## Configuration

The config is a folder, in two parts: how HydraPoT behaves, and the host it pretends to be.

```
config/
  hydrapot.yaml          how HydraPoT behaves: ports, agents, routing, limits, dashboard
  machine/               the host it mimics (the template's: a plain Ubuntu web server)
    machine.yaml           hostname, OS, kernel, hardware, users, packages, network
    files.yaml             its folders and decoy files; their contents in decoys/
  examples/gpu-server/   another host to start from: an 8x H100 training node
  local/                 YOURS, never in git: the same layout, only what you change
```

`config/` in git is the template everyone gets. Your own settings go in `config/local/`:
`config/local/hydrapot.yaml` needs only the keys you change, and `config/local/machine/`,
when it exists, replaces the template's host whole. `hp --init` writes both, and gives your
host a hostname of its own so two installs are not one host.

An older single `config.yaml` at the top of the repo still works: when it exists it is the
whole config, and `hp --init` keeps writing it.

<details>
<summary><b>Main options</b></summary>

| Key | What it sets | Example |
|---|---|---|
| `honeypot.hostname` | Hostname the attacker sees | `psu` |
| `honeypot.os` | OS the honeypot claims to run | `Ubuntu 22.04 LTS` |
| `honeypot.host` / `honeypot.port` | Where the SSH server listens | `127.0.0.1` / `2223` |
| `honeypot.instance_name` | Sensor name in the dashboard | `default` |
| `honeypot.max_sessions` / `max_sessions_per_source` | Attackers connected at once, in total and from one address, so one bot cannot take every slot. `0` = no limit | `50` / `10` |
| `agents.cowrie.enabled` / `port` | Use Cowrie, and where it listens | `true` / `2222` |
| `agents.on_device.enabled` | Use the local model | `true` |
| `agents.on_device.model` / `gguf_file` | Hugging Face repo and weight file | `unsloth/Qwen3.5-4B-GGUF` |
| `agents.on_device.mode` | `local`, `ollama` or `remote` | `local` |
| `agents.cloud.enabled` / `provider` / `model` / `base_url` | The cloud model | `openai` |
| `agents.cloud.daily_call_limit` / `session_call_limit` | Most cloud calls attackers can cost you per 24 h and per session; past them the local model or Cowrie answers. `0` = no limit | `1000` / `60` |
| `routing.mode` | `smart_router` (Honey Router) or `user_control` | `smart_router` |
| `routing.fallback` | Agent used when the chosen one fails | `cowrie` |
| `logging.fi_threshold` | Lowest score kept as a notable session | `2` |
| `logging.retention_days` | Delete older records; `0` keeps everything | `0` |

</details>

<details>
<summary><b>API keys</b></summary>

Secrets never go in the config. Put them in `.env` (or the real environment, which wins):

| Variable | Used by |
|---|---|
| `CLOUD_AGENT_API_KEY` | the cloud responder |
| `AI_API_KEY` | the AI analyst in the dashboard |
| `HYDRAPOT_API_KEY` | the REST API, when you want it locked |

```bash
cp .env.example .env && $EDITOR .env
```

</details>

<details>
<summary><b>What to install</b></summary>

`pip install -e .` is everything a Cowrie-only or cloud-model sensor needs, including the
whole prompt-injection guardrail: a few hundred MB, no torch. Add only the parts you use:

| Install | Adds | Size |
|---|---|---|
| `pip install -e .` | Cowrie, the cloud model, the dashboard, the guardrail | small |
| `".[local-model]"` | the local GGUF model (llama.cpp, compiled; see below) | small, needs a C++ toolchain |
| `".[router]"` | the Honey Router (`routing.mode: smart_router`) | large (torch) |
| `".[hf-model]"` | a local Hugging Face model that is not a GGUF | large (torch) |
| `".[nemo]"` | the real NeMo Guardrails engine, as in the paper; without it the detector checks the same patterns with the same verdicts | medium |
| `".[all]"` | everything | large |

Combine them: `pip install -e ".[local-model,router]"`. `hp --run` names the extra a
setting needs if it is missing. In Docker: `EXTRAS=router docker compose build`.

</details>

<details>
<summary><b>The local model (GGUF or Ollama)</b></summary>

The local model needs `llama-cpp-python`, which is compiled from source:

```bash
sh tools/install_local_model.sh        # handles the macOS SDK problem
pip install -e ".[local-model]"        # or directly, with a working toolchain
```

You need a C++ toolchain: `xcode-select --install` (macOS), `sudo apt install build-essential cmake`
(Ubuntu), and `CMAKE_ARGS="-DGGML_CUDA=on" pip install llama-cpp-python` for an NVIDIA GPU.

Get the model with `hp --init` (say yes to the download), or by hand:
`huggingface-cli download unsloth/Qwen3.5-9B-GGUF Qwen3.5-9B-Q5_K_M.gguf`.

**Ollama instead:** install [Ollama](https://ollama.com), run `hp --init` and pick **Ollama**.
`hp --run` checks Ollama is up and has the model. `OLLAMA_HOST` or
`agents.on_device.base_url` points at another machine.

No local model? Set `agents.on_device.enabled: false`; Cowrie and the cloud cover every command.

</details>

<details>
<summary><b>Change the machine attackers see</b></summary>

The host is a folder: `machine.yaml` (`system_state.hardware`, `users`, `extra_packages`,
`network`) and `files.yaml` (`filesystem`). The template is a plain Ubuntu web server;
`config/examples/gpu-server/` is the 8× NVIDIA H100 training node from the HydraPoT paper.
To mimic another host, copy one to `config/local/machine/` and edit it there (`hp --init`
offers this). Then `hp --run`: it rebuilds the fake filesystem and restarts Cowrie when the
host changed. Nothing in the format is GPU-specific; any Linux server can be described.

- **Bait files:** put the file in the host's `decoys/` folder and list it under
  `filesystem.files` with `source: decoys/<name>`. Write `@OPENAI_KEY@`, `@HF_TOKEN@`,
  `@WANDB_KEY@`, `@AWS_KEY_ID@`, `@AWS_SECRET@`, `@STRIPE_KEY@`, `@DB_PASSWORD@`,
  `@ETH_WALLET@` or `@ETH_PRIVKEY@` for a generated fake secret.
- **Daemons:** `plugins/cowrie/processes.json` tags each one with its package; a host shows
  the daemons whose package is in its `extra_packages`.
- **GPUs:** `hardware.gpus` drives `nvidia-smi`. A process whose command contains `train.py`
  takes one GPU, so killing it idles the card.
- **Returning attackers** find what they left (`honeypot.remember_attackers`); a rebuilt machine
  starts them fresh.

The OS release, kernel, accounts and so on come from a real container of the image in
`system_state.stock_image`. Snapshot it once, and again when you change the image:

```bash
python plugins/image_snapshot.py && python plugins/ubuntu_commands.py
python plugins/cowrie_fs.py && docker-compose up -d --force-recreate cowrie
```

</details>

<details>
<summary><b>Keep Cowrie away from your network</b></summary>

Nothing an attacker types runs on your machine: the shell is emulated, and the Cowrie
container has no capabilities and capped processes, memory and CPU. To also block it
from your LAN and this host (the internet stays open):

```bash
sudo deploy/cowrie-egress.sh     # --check to see the rules, --remove to undo
```

The rules do not survive a reboot; run it again afterwards.

</details>

## Dashboard and API

`hp --dashboard` starts Caddy and serves **https://localhost:8443** (HTTPS only).
Make a login first with `hp --dashboard-passwd`; until then the dashboard shows a page
saying so. Caddy must be installed ([guide](https://caddyserver.com/docs/install)) or
placed at `data/bin/caddy`.

<details>
<summary><b>Dashboard options</b></summary>

Under `dashboard:` in `hydrapot.yaml`:

| Key | Default | Purpose |
|---|---|---|
| `https_port` | `8443` | Port Caddy serves HTTPS on |
| `tls_cert` / `tls_key` | empty | Your own certificate (both or neither). Empty uses Caddy's local CA |
| `tls_names` | empty | Extra DNS names for the certificate |

With the local CA, trust its root once per browser:
`data/caddy/data/caddy/pki/authorities/local/root.crt`.

</details>

<details>
<summary><b>REST API endpoints</b></summary>

All read-only, under `/api/v1`, served by the dashboard process.

| Endpoint | Purpose |
|---|---|
| `/health`, `/capabilities`, `/overview` | Status, enabled features, summary |
| `/sessions`, `/sessions/{id}` | Sessions and their commands |
| `/sources/{ip}` | Activity from one address |
| `/alerts`, `/alerts/{id}` | Alerts |
| `/detections`, `/detections/{id}` | Detections |
| `/correlations/{id}` | One correlation |
| `/threats/iocs`, `/threats/iocs/{ioc}` | Indicators of compromise |
| `/threats/mitre`, `/threats/mitre/{technique_id}` | MITRE ATT&CK techniques seen |
| `/export` | Export collected data |

```bash
curl -k https://localhost:8443/api/v1/health
```

</details>

## How it fits together

```
attacker ──SSH──► core/ssh_server.py ─► shell/session.py ─► core/router.py
                                                                │
                                     ┌──────────────────────────┼──────────────────────────┐
                                     ▼                          ▼                          ▼
                              Cowrie (Docker)              local model                cloud model
                                     └──────────────────────────┼──────────────────────────┘
                                                                ▼
                                                       core/storage/ (SQLite)
                                                                │
                                          threat_intel/ (IOC, MITRE, alerts) · api/ (REST + dashboard)
```

<details>
<summary><b>Project structure</b></summary>

```
main.py         wires the running system together
core/           SSH server, router, storage, config loader
shell/          command handling and session state
agent_manager/  the three responders
honeyrouter/    the Honey Router (hp --router)
guardrail/      prompt-injection defences (NeMo)
threat_intel/   IOC extraction, MITRE mapping, detection, alerts
hydrasentinel/  dashboard pages
api/            REST API and the FastAPI host
plugins/        scoring rules, static handlers, Cowrie filesystem, decoys
prompt/         prompt templates
cost/           API billing and GPU electricity
cli/            the hp command and the setup wizard
deploy/ tools/  systemd templates and maintenance scripts
finetuning/     LoRA scripts (development only)
tests/          test suite
```

</details>

## Troubleshooting

<details>
<summary><b>Common problems</b></summary>

- **"No data yet" on the dashboard:** the database has no sessions yet. Run the honeypot and
  connect to it once. Run `hp` from the project folder; the database path is relative to it.
- **Port already in use:** stop an old dashboard with `hp --dashboard-stop`.
- **"Caddy is not installed":** install it, or put the binary at `data/bin/caddy`.
- **Empty world map:** the geolocation database downloads when the dashboard starts and needs
  network access.
- **Cloud responder disabled:** the key comes from the environment variable named in
  `agents.cloud.api_key_env`, not from the config. Check it is set where you run `hp --run`.
- **macOS build error `ld: tapi error`:** your Command Line Tools are broken, not this project.
  Reinstall them: `sudo rm -rf /Library/Developer/CommandLineTools && sudo xcode-select --install`.

</details>

## Development

<details>
<summary><b>Tests, dependency check, CI, running as a service</b></summary>

```bash
pip install pytest && pytest tests/       # tests (pytest is not a declared dependency)
pip install deptry && deptry .            # every import must be declared in pyproject.toml
python tools/install_service.py --user --print   # systemd units (prints, does not install)
```

CI runs on every push: `ci.yml` checks every file compiles and the dashboard boots;
`dependencies.yml` runs deptry. The GPU stack is never installed in CI.

</details>

## Limitations

- The Honey Router learns from the recorded benchmark in `experiment_data/results/partC/`,
  so keep that folder in your checkout.
- The REST API is open unless you set `HYDRAPOT_API_KEY`.
- `torch` is always installed, even if you only want the dashboard.
- Cowrie needs Docker; there is no other static responder.
- The test suite was not run while writing this README.

## Threat intelligence sources

HydraPoT builds on open security resources. The rules, analytics and data stay with their
authors; see each project for its license.

| Source | Used for |
|---|---|
| [SigmaHQ](https://github.com/SigmaHQ/sigma) | 180 upstream detection rules (`threat_intel/rules/upstream/`) |
| [MITRE ATT&CK](https://github.com/mitre-attack/attack-stix-data) | Technique and tactic catalog |
| [AWS CLI reference](https://docs.aws.amazon.com/cli/latest/reference/) | Command names behind the T1098.003 and T1087.004 cloud rules |
| [MISP Warninglists](https://github.com/MISP/misp-warninglists) | Filtering known-benign indicators |
| [IANA TLD list](https://data.iana.org/TLD/tlds-alpha-by-domain.txt) | Rejecting non-existent domains |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | Ground truth for measuring ATT&CK mapping accuracy; the command forms behind the cloud rules (T1552.005, T1530, T1619, T1136.003) come from its atomics (Red Canary, MIT license) |
| [MITRE CAR](https://github.com/mitre-attack/car) | Validation only; never tags at runtime |
| [msticpy](https://github.com/microsoft/msticpy) | Design reference for IOC extraction; not installed, no code used |

<details>
<summary><b>What is HydraPoT's own work</b></summary>

- **39 detection rules** in `threat_intel/rules/local_custom/`, written for this project in
  Sigma's schema. They are not SigmaHQ rules.
- **Two-tier rule resolution:** upstream first, local as fallback.
- **IOC patterns** (URL, IPv4/6, hashes, wallet addresses, CVE, email, paths) in
  `threat_intel/ioc_extractor.py`, and the **STIX 2.1 export**.
- Only benign-listing sources are used. No malicious-indicator feed is consulted, so every
  detection comes from HydraPoT's own rules.

> **Attribution notice:** the original rules, analytics, datasets and intellectual property
> remain with their authors and organisations. Their inclusion does not imply endorsement,
> affiliation or ownership by HydraPoT.

</details>

## Cite

```bibtex
@inproceedings{saengtong2026hydrapot,
  author    = {Saengtong, Kamolchanok and Saengyingyongwattana, Chutirat and
               Janpuangtong, Sasin and Rattanavipanon, Norrathep},
  title     = {HydraPoT: A Configurable Multi-Agent Framework for Cost-Aware
               LLM-Assisted Honeypots},
  booktitle = {Proceedings of the 21st Asian Internet Engineering Conference},
  pages     = {121--130},
  year      = {2026},
  doi       = {10.1145/3858062.3858400}
}
```

## License

MIT. See [license](./license).
