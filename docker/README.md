# Running HydraPoT with Docker

HydraPoT has **two front doors onto one codebase** — pick by what you want to do:

| | GitHub clone | Docker |
|---|---|---|
| **For** | reading / editing / extending the code, re-running experiments | deploying a working honeypot with zero setup |
| **How** | `pip install -e .` then `hp --run` | `docker compose up` |
| **Needs** | a Python 3.10 to 3.13 env (GPU for on-device) | just Docker |

Both run the **same `main.py`** and — critically — the **same config folder**.

---

## The config folder is the single source of truth

This is the rule that keeps the two doors from diverging. **Neither door
configures HydraPoT by changing code or rebuilding an image** — both read
`config/`: the template in git, plus your own changes in `config/local/`
(see the main README's Configuration section):

- GitHub: the `config/` in your working tree.
- Docker: that **same folder, mounted** into the container read-only
  (`./config:/app/config:ro`).

To change the model, routing, FI bands, or which arms are enabled, you **edit
`config/local/hydrapot.yaml` and restart** — never rebuild. A single
`config.yaml` from an older checkout is not mounted: move your changes into
`config/local/`. The on-device arm is toggled by
`agents.on_device.enabled` in config, so even the CPU and GPU images differ only
in what they *can* run, not in how they are configured.

---

## Quickstart (CPU — no GPU needed)

```bash
git clone https://github.com/Kamolchanok-Saengtong/HydraPoT.git && cd HydraPoT
docker compose up -d         # pulls the image (or builds it), starts everything
docker compose logs dashboard | grep -A4 "first sign-in"    # the first login
```

That is all: no Python, no Node, no compiler on your machine.

- **Honeypot:** SSH on port 2223 (`HONEYPOT_PORT=22 docker compose up -d` for 22).
- **Dashboard:** **https://localhost** (HTTPS only, port 443). Sign in as `admin`
  with the password from the log, then change it:
  `docker compose exec dashboard hp --dashboard-passwd`.
  Caddy's internal CA signs the certificate, so the browser warns once. For
  another port or hostname: `HTTPS_PORT=8443 TLS_SITE=my.host docker compose up -d`.
- **API:** the container makes an API key on first start, in `data/api_key`.
  Send it as `X-API-Key` (or set your own `HYDRAPOT_API_KEY` in `.env`).
- **What answers:** the container starts with whatever can run and says so in
  `docker compose logs hydrapot`. With no `.env` that is Cowrie only. For the
  cloud model, `cp .env.example .env`, add your key, `docker compose up -d`.
  The local model needs `EXTRAS=local-model docker compose build` (below).
- Edit `config/local/hydrapot.yaml` (only the keys you change), then
  `docker compose restart` to apply changes.
- Services restart on their own after a crash or a host reboot.
- The dashboard hides sessions from private and loopback source IPs by default,
  treating them as experiment traffic. On a LAN or lab sensor, where private
  addresses are the real attackers, set `dashboard.show_private_sources: true`
  in `config/local/hydrapot.yaml`.

### On-device model on CPU

Build the CPU image with the model runtime, then put the model in the cache volume:

```bash
EXTRAS=local-model docker compose build     # compiles llama-cpp-python (minutes)
# EXTRAS takes any pyproject.toml extras: EXTRAS=local-model,router
# set agents.on_device.enabled: true, then start as above
```

A 9B model on CPU answered in about 60 s per command on a 16-core host, so an
attacker would see a hang. Use the GPU image, `agents.on_device.mode: remote`
pointing at a GPU host, or a smaller model.

Secrets (API keys) live in `.env` and are passed at runtime — they are **never**
baked into the image (see `docker/.dockerignore`).

---

## Full / research variant (GPU — on-device arm on)

Needs an NVIDIA GPU and the NVIDIA Container Toolkit on the host. The overlay
builds the CUDA image and passes the GPU to the honeypot; the rest of the stack
is unchanged.

```bash
# set agents.on_device.enabled: true in config/local/hydrapot.yaml, then:
docker compose -f docker-compose.yml -f docker-compose.gpu.yml up --build
```

The agent offloads every layer to the GPU (`n_gpu_layers=-1`), so the model
must fit in VRAM. The first build compiles llama-cpp-python with CUDA and
needs roughly 10 GB of disk. Model weights download once at runtime into the
`hf-cache` volume, not into the image.

---

## What's in this folder

| file | role |
|---|---|
| `Dockerfile` | CPU image (`hydrapot:latest`) — the default |
| `Dockerfile.gpu` | GPU image (`hydrapot:gpu`) — adds the on-device arm; used via `docker-compose.gpu.yml` |
| `.dockerignore` | keeps secrets + large data OUT of the image |
| `entrypoint.sh` | one image, picks honeypot vs dashboard via `SERVICE` |
| `README.md` | this file |
