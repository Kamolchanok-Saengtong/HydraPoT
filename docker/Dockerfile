# ─────────────────────────────────────────────────────────────────────────────
# HydraPoT — CPU image (the "pull & run" default)
#
# Runs the Cowrie + Cloud arms out of the box, without torch. The on-device LLM
# arm is OFF by default (it needs a GPU) so this image runs on any laptop. For the on-device
# arm, build docker/Dockerfile.gpu instead (-> the hydrapot:gpu tag).
#
# This image is just your GitHub install wrapped in a sealed box: the same
# `pip install .` + the same `hp` command the native door uses. Nothing here
# changes the app — it only packages it.
#
#   docker build -f docker/Dockerfile -t hydrapot:latest .
# ─────────────────────────────────────────────────────────────────────────────
# The dashboard's static pages, built here so running the image needs no Node.
FROM node:22-slim AS web
WORKDIR /web
COPY hydrasentinel/web/package.json hydrasentinel/web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY hydrasentinel/web/ ./
RUN npm run build

FROM python:3.11-slim

WORKDIR /app

# Optional parts, as pyproject.toml extras: EXTRAS=router,local-model ...
# WITH_LOCAL_MODEL=1 is the older switch for local-model (llama-cpp-python, which
# compiles from source: several minutes).
ARG EXTRAS=""
ARG WITH_LOCAL_MODEL=0

# A C++ toolchain only to compile llama-cpp-python: every base package ships a
# wheel, and the compiler alone is ~360 MB of the image.
RUN case ",$EXTRAS,$WITH_LOCAL_MODEL," in *,local-model,*|*,all,*|*,1,*) \
        apt-get update && apt-get install -y --no-install-recommends build-essential cmake \
        && rm -rf /var/lib/apt/lists/* ;; esac

# Dependencies first, in layers that depend only on pyproject.toml, so editing
# code later rebuilds in seconds instead of re-downloading everything.
COPY pyproject.toml README.md ./
RUN pip install --no-cache-dir --upgrade pip
# The base install: Cowrie, the cloud model, the dashboard and the guardrail.
# No torch, so the image stays small.
RUN python -c "import tomllib; print('\n'.join(tomllib.load(open('pyproject.toml','rb'))['project']['dependencies']))" > /tmp/requirements.txt \
    && pip install --no-cache-dir -r /tmp/requirements.txt

# CPU-only torch first when an extra needs it: the CUDA wheel adds several GB.
RUN case ",$EXTRAS," in *,router,*|*,hf-model,*|*,all,*) \
        pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu ;; esac

# Now the full source, installed EDITABLE like the native door. Paths in the code
# (config.yaml, data/, the account DB) resolve relative to the source tree, so
# they must land in /app where compose mounts them -- a normal install would
# resolve them inside site-packages and miss the mounted volume.
COPY . .
COPY --from=web /web/out hydrasentinel/web/out
RUN extras="$EXTRAS"; [ "$WITH_LOCAL_MODEL" = "1" ] && extras="${extras:+$extras,}local-model"; \
    if [ -n "$extras" ]; then pip install --no-cache-dir -e ".[$extras]"; \
    else pip install --no-cache-dir -e . --no-deps; fi

# HF model cache lives on a mounted volume (see docker-compose.yml) so weights
# download once, never into the image.
ENV HF_HOME=/app/data/hf-cache
# Logs in order and at once in `docker compose logs`, not held in a buffer.
ENV PYTHONUNBUFFERED=1

# Picks honeypot vs dashboard from the SERVICE env var (set by compose).
ENTRYPOINT ["bash", "docker/entrypoint.sh"]
