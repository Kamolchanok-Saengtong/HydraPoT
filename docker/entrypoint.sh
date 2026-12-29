#!/usr/bin/env bash
# One image, several roles. docker-compose sets SERVICE to pick which one this
# container plays, so the honeypot and the dashboard share a single image
# instead of needing two.
#
# Note the --host 0.0.0.0: inside a container, 127.0.0.1 is only reachable from
# WITHIN the box. Binding 0.0.0.0 lets other containers and the host reach it.
set -euo pipefail

# A command given to the container wins over the role, so one-off tasks work:
#   docker-compose run --rm dashboard hp --dashboard-passwd
if [ "$#" -gt 0 ]; then
  exec "$@"
fi

case "${SERVICE:-honeypot}" in
  honeypot)
    # Start with what this image and .env can run (see preflight.docker_overrides):
    # a fresh clone has no model and no key, and a refusing container only restarts.
    eval "$(python - <<'PY'
import shlex, sys
from core.config_loader import load_config
from cli.preflight import docker_overrides
env, notes = docker_overrides(load_config())
for n in notes:
    print("[docker] " + n, file=sys.stderr)
if notes:
    print("[docker] see docker/README.md to turn these on", file=sys.stderr)
for k, v in env.items():
    print(f"export {k}={shlex.quote(v)}")
PY
)"
    exec hp --run --host 0.0.0.0
    ;;
  dashboard)
    # First start: an admin with a random password, printed here once. Reading
    # this log already needs access to the host, like running hp --dashboard-passwd.
    python - <<'PY'
from hydrasentinel import auth
pw = auth.first_admin()
if pw:
    print("\n" + "=" * 62 +
          "\n  HydraSentinel: first sign-in\n"
          "\n    username  admin\n    password  " + pw + "\n"
          "\n  Change it:  docker compose exec dashboard hp --dashboard-passwd"
          "\n" + "=" * 62 + "\n", flush=True)
PY
    # Caddy publishes this container on every interface, and /api/v1 is open
    # while HYDRAPOT_API_KEY is unset (natively hp refuses a public bind, which
    # is what makes that safe; Docker goes around it). So a container without a
    # key makes one, once, kept in data/ so SIEM scripts can read it. The
    # browser does not need it: a signed-in operator session counts instead.
    if [ -z "${HYDRAPOT_API_KEY:-}" ]; then
      if [ ! -s data/api_key ]; then
        (umask 077; python -c "import secrets; print(secrets.token_urlsafe(32))" > data/api_key)
        echo "[docker] HYDRAPOT_API_KEY was not set: made one in data/api_key (send it as X-API-Key)"
      fi
      HYDRAPOT_API_KEY="$(cat data/api_key)"
      export HYDRAPOT_API_KEY
    fi
    # Serves its internal port INSIDE the container so the proxy service in
    # front (compose's Caddy, or an org's own) can reach it over the Compose
    # network; hp only allows this inside the real dashboard container. TLS is
    # that proxy's job -- see proxy/README.md.
    exec hp --dashboard --foreground
    ;;
  *)
    # Any other value: run it as a raw command (handy for one-off tasks,
    # e.g. `docker compose run hydrapot bash`).
    exec "$@"
    ;;
esac
