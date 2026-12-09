#!/usr/bin/env bash
# Start the demo stack: SOC inbox (8099), n8n (5678), honeypot (2223).
# n8n and the honeypot are started only if their port is not already listening.
DEMO="$(cd "$(dirname "$0")" && pwd)"; HP="$(dirname "$DEMO")"; D=/mnt/data-partition/n8n   # D = n8n install + data (kept outside the repo)
up() { ss -ltn | grep -q ":$1 "; }
up 8099 || (cd $DEMO && nohup python3 soc_inbox.py > $D/inbox.log 2>&1 &)
# API instance for n8n enrichment: reads the current config (show_private_sources), unlike an old dashboard
up 8052 || (cd $HP && HP_IOC_TTL_SEC=5 nohup honeypot_new/bin/python -m uvicorn api.api_server:api --host 127.0.0.1 --port 8052 --log-level warning > $D/api8052.log 2>&1 &)
if ! up 5678; then
  . $DEMO/n8n_env.sh
  $D/app/node_modules/.bin/n8n import:workflow --input=$DEMO/workflow.json >/dev/null 2>&1
  $D/app/node_modules/.bin/n8n import:workflow --input=$DEMO/workflow_canary.json >/dev/null 2>&1
  $D/app/node_modules/.bin/n8n update:workflow --id=hydrapotsoar01 --active=true >/dev/null 2>&1
  $D/app/node_modules/.bin/n8n update:workflow --id=hydrapotcanary01 --active=true >/dev/null 2>&1
  nohup $D/app/node_modules/.bin/n8n start > $D/n8n.log 2>&1 &
fi
if ! up 2223; then
  # where the bait file phones home: this machine's address, port of the SOC page
  [ -f $DEMO/.canary_token ] || python3 -c 'import uuid;print(uuid.uuid4().hex)' > $DEMO/.canary_token
  export HYDRAPOT_CANARY_URL=http://$(hostname -I | cut -d' ' -f1):8099/canary/$(cat $DEMO/.canary_token)
  echo $HYDRAPOT_CANARY_URL > $DEMO/.canary_url
  [ -f $DEMO/keys.env ] && . $DEMO/keys.env      # TEAMS_WEBHOOK_URL: read by HydraPoT's own Teams channel
  cd $HP && export N8N_WEBHOOK_URL=http://127.0.0.1:5678/webhook/hydrapot SOC_INCIDENT_URL=http://127.0.0.1:8099/soc
  nohup honeypot_new/bin/hp --run > $D/hp_run.log 2>&1 &
fi
echo "n8n    http://<this-machine>:5678   (workflow: HydraPoT SOAR playbook)"
echo "SOC    http://<this-machine>:8099"
echo "attack python3 $DEMO/attack_demo.py   (run it TWICE)"
echo "honeypot takes ~1 min to load; wait for port 2223:  ss -ltn | grep 2223"
