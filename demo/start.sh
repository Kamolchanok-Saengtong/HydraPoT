#!/usr/bin/env bash
# Start the demo's SOC incident page (port 8099), the stand-in for a company's ticket system.
# Everything else is started by hand with its own command; see RUNBOOK.md section 5.
DEMO="$(cd "$(dirname "$0")" && pwd)"
ss -ltn | grep -q ":8099 " && { echo "SOC page already running on :8099"; exit 0; }
cd "$DEMO" && nohup python3 soc_inbox.py > /tmp/soc_inbox.log 2>&1 &
echo "SOC    http://<this-machine>:8099"
