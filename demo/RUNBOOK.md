# HydraPoT demo runbook

## Files in this folder
| File | What it is |
|---|---|
| `attack_demo.py` | THE attack script (cryptominer drop, reverse shell, persistence, log wiping). Run it **twice**. A new take after 15 min gets a fresh alert automatically. |
| `block_ip.sh` | Active-defense step. Dry-run: prints `sudo ufw insert 1 deny from <ip>`. `BLOCK_LIVE=1` runs it (never for private IPs) |
| `keys.env.example` | Copy to `keys.env`, add free AbuseIPDB + VirusTotal keys |
| `workflow.json` | The n8n playbook. Import: `n8n import:workflow --input=workflow.json` |
| `soc_inbox.py` + `page.html` | The stand-in SOC page (port 8099) n8n sends to |
| `n8n_env.sh` | n8n settings (port 5678, local timezone, no telemetry) |
| `start.sh` / `stop.sh` / `reset_soc_page.sh` | Start the stack / stop it by port / clear the SOC page |

## Before filming
1. `./start.sh`, then wait for the honeypot: `ss -ltn | grep 2223` (about 1 min).
2. In HydraPoT (temporary, undo after): `threat_intel/alerts.yml` webhook `enabled: true`,
   `threat_intel/rules/alert_sinks.yml` sink `channels` `enabled: true`,
   `config.yaml` `dashboard.show_private_sources: true`,
   `threat_intel/sweeper.py` `SWEEP_INTERVAL_SEC = 15` (shipped value 300). Restart `hp --run` after.
3. `./reset_soc_page.sh`, open n8n (Executions tab) and the SOC page side by side.

## The take
`python3 attack_demo.py` twice. Within about 15 s: a new n8n execution, then the SOC page shows
the incident with MITRE techniques, the ESCALATE decision and the firewall block request.

## Why two runs
Alerts come from the same command sequence appearing in 2+ sessions (shared sequence rule).

## Undo after filming
`cd /mnt/data-partition/honeypot && git checkout threat_intel/`, set `show_private_sources: false`, `./stop.sh`.

## Playbook (matches the professor's design)
Webhook -> critical? -> enrich from HydraPoT API (attacker IP, ATT&CK techniques, IOCs) -> Switch by MITRE
(Credential Access / Execution / Ingress-C2 -> active defense; reconnaissance -> log only) ->
AbuseIPDB (IP) + VirusTotal (IOC) -> active defense (`block_ip.sh`) -> incident card on the SOC page.
n8n calls the HydraPoT API on port 8052, started by `start.sh` so it reads the current config.
