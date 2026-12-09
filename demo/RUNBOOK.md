# HydraPoT live demo runbook

Everything below is in the order you present it. Commands are copy-paste.
`HP=/mnt/data-partition/honeypot` and the virtualenv is `honeypot_new`.

```bash
cd /mnt/data-partition/honeypot && source honeypot_new/bin/activate
```

## 0. What is in this folder
| File | What it is |
|---|---|
| `start.sh` / `stop.sh` | Start / stop the demo stack (SOC page, API, n8n, honeypot) by port |
| `attack_demo.py` | The one attack script. Run it **twice**. `--check` rule-tests it, `--last` re-checks the newest session |
| `workflow.json` | n8n alert playbook (18 numbered nodes in 5 stages) |
| `workflow_canary.json` | n8n canary-trap playbook |
| `soc_inbox.py` + `page.html` | Stand-in SOC page (port 8099), threat feed `/blocklist.txt`, canary endpoint |
| `block_ip.sh` | Active defense. Dry run: prints `sudo ufw insert 1 deny from <ip>` |
| `keys.env` | Git-ignored. Teams webhook URL (and optional AbuseIPDB / VirusTotal keys). Template: `keys.env.example` |
| `reset_soc_page.sh` | Empty the SOC page and the feed before a take |

## 1. The scenario (cloud / ML server)
The fake machine is `dgx-h100-02`, an ML training server of "Nexa ML". It is declared in
`config.yaml`; nothing is read from the real host. What makes it a cloud scenario:
- `/home/mlops/.aws/credentials`, `/home/mlops/.huggingface/token`, `/opt/ai-training/.env`
  (cloud keys, API tokens, `CHECKPOINT_BUCKET=s3://nexa-ml-checkpoints/llama3-70b`)
- `mlops` bash history and a cron job that run `aws s3 sync` to that bucket
- `/home/mlops/admin_backup_notes.txt`: the canary bait (section 6)

Key values are random fakes generated at build time from `plugins/decoys/*`.

## 2. Install (show this first)
```bash
python3.10 -m venv .venv && source .venv/bin/activate
pip install -e ".[local-model]"       # drop [local-model] if you will not run a GGUF model
cp .env.example .env                   # API keys go here, never in config.yaml
hp --init                              # wizard -> config.yaml, ends with the Honey Router step
docker-compose up -d cowrie            # Compose v2: docker compose up -d cowrie
hp --router                            # train + approve the Honey Router (if --init skipped it)
hp --run                               # honeypot on port 2223 (preflight checks first)
```

## 3. Edit the fake filesystem and rebuild it
This is the step to show: **edit `config.yaml`, then rebuild Cowrie's `fs.pickle`.**

1. In `config.yaml`, under `filesystem: -> files:`, add an entry and put its text in `plugins/decoys/`:
   ```yaml
   /home/mlops/admin_backup_notes.txt:
     uid: 1001
     gid: 1001
     perms: '0640'
     mtime: 2026-12-01 09:05
     source: decoys/admin_backup_notes.txt
   ```
   Dirs go under `filesystem: -> dirs:`. Placeholders such as `@AWS_KEY_ID@`, `@AWS_SECRET@`,
   `@HF_TOKEN@` in a decoy are replaced with random fakes. `@CANARY_URL@` becomes the canary link.
2. Rebuild. **Easy way:** just run `hp --run`. It sees that config.yaml changed, prints
   "the machine in config.yaml changed - rebuilding what attackers see", regenerates the pickle
   and recreates the Cowrie container.
3. **Manual way (to show what the pickle is):**
   ```bash
   python plugins/cowrie_fs.py          # writes plugins/cowrie/fs.pickle, prints one line per file
   docker rm -f honeypot_cowrie_1 && docker-compose up -d cowrie     # Compose v1; v2: docker compose up -d --force-recreate cowrie
   ```
4. Check it as an attacker would:
   ```bash
   ssh -p 2223 root@127.0.0.1           # password: admin
   ls /home/mlops && cat /home/mlops/admin_backup_notes.txt
   ```
**If you change `HYDRAPOT_CANARY_URL`, rebuild with the manual way** (the link is baked into the pickle).

## 4. Connect the SOAR, the SOC page and Teams (production settings)
All three destinations are HydraPoT alert channels, declared in `threat_intel/alerts.yml`.
1. `threat_intel/rules/alert_sinks.yml`: the sink named `channels` -> `enabled: true`
2. `threat_intel/alerts.yml`, under `channels:` set `enabled: true` on:
   - `n8n` (the SOAR playbook; URL from `N8N_WEBHOOK_URL`)
   - `soc` (the SOC incident page; URL from `SOC_INCIDENT_URL`)
   - `teams` (Microsoft Teams; URL from `TEAMS_WEBHOOK_URL`)
3. Put the three URLs in `.env` (or export them; `start.sh` does it, Teams from `demo/keys.env`):
   ```bash
   export N8N_WEBHOOK_URL=http://127.0.0.1:5678/webhook/hydrapot     # n8n: first node, "Production URL"
   export SOC_INCIDENT_URL=http://127.0.0.1:8099/soc
   export TEAMS_WEBHOOK_URL='https://prod-..logic.azure.com/workflows/...'
   ```
HydraPoT then sends every alert to all three itself. The SOC page opens the incident at once and n8n
adds the enrichment to the same incident. Teams gets HydraPoT's own alert card, and n8n posts a second card titled "SOAR response". Deliveries are logged in `data/logs/alert_deliveries.jsonl`.
The n8n playbook reports back through the production API: `POST /api/v1/soar/report`
(logged in `data/logs/soar_actions.jsonl`), which the HydraSentinel SOAR page reads.

Two more demo-only settings: `config.yaml` `dashboard.show_private_sources: true` (so attacks from
this machine are not hidden) and `threat_intel/sweeper.py` `SWEEP_INTERVAL_SEC = 15` (shipped: 300).
The SOC page (port 8099) is a prototype; `start.sh` runs it.

## 5. Start everything
```bash
cd demo && ./start.sh
ss -ltn | grep -E ':2223|:5678|:8099|:8052'     # honeypot needs about 1 minute
```
Open in the browser: n8n http://127.0.0.1:5678 (log in first), SOC page http://127.0.0.1:8099,
HydraSentinel https://localhost:8443. Restart the dashboard to load new pages:
```bash
hp --dashboard-stop && hp --dashboard          # first time: hp --dashboard-passwd
```
Then `./reset_soc_page.sh`.

## 6. The live demo (about 8 minutes)
1. **Fake machine (1 min):** SSH in, `ls /home/mlops`, `cat .aws/credentials`, `cat admin_backup_notes.txt`.
2. **Attack (2 min):** `python3 attack_demo.py`, then again about 20 s later. Phases: recon,
   credential theft, cloud + API key abuse (IMDS, `aws s3`, `aws iam`), persistence, malware
   download, miner, reverse shell, cover tracks. **Two runs are needed**: an alert comes from the same
   command sequence in 2+ sessions.
3. **n8n (1 min):** the Executions tab. Within about 15 s of the second run a new execution
   lights up the stages Receive, Enrich, Decide, Respond, Notify.
4. **SOC page (1 min):** incident with ATT&CK techniques, IOCs, threat-intel verdicts,
   ESCALATE, the dry-run `ufw` block. Show the threat feed `/blocklist.txt`.
5. **Teams (1 min):** the incident card.
6. **Canary trap (1 min):** the attack script opens the bait link from "the attacker's laptop"
   (you can also open it on your phone). The SOC page shows REAL IP, proxy header, user agent;
   Teams gets a "CANARY TRIPPED" card.
7. **HydraSentinel, SOAR page (1 min):** every connection active, how many each has sent, and what
   information each carries.

### Canary trap: which file is where
| What | Where |
|---|---|
| The bait the attacker sees | inside the honeypot: `/home/mlops/admin_backup_notes.txt` |
| Its text, with the `@CANARY_URL@` placeholder | `plugins/decoys/admin_backup_notes.txt` |
| Declares the file in the fake filesystem | `config.yaml` -> `filesystem: -> files: -> /home/mlops/admin_backup_notes.txt` |
| Where the link points | env `HYDRAPOT_CANARY_URL` (`start.sh` sets it and saves it in `demo/.canary_url`; token in `demo/.canary_token`) |
| Built into Cowrie | `plugins/cowrie/fs.pickle`, made by `plugins/cowrie_fs.py` (`hp --run` rebuilds when the URL changes) |
| Listener that catches the open | `demo/soc_inbox.py` (`/canary/<token>`), the stand-in for a service such as Canarytokens |
| n8n workflow that alerts | `demo/workflow_canary.json` ("HydraPoT canary trap") |
| Where you see the result | SOC page "Canary trap" panel, Teams "CANARY TRIPPED" card, HydraSentinel SOAR page |

How to show it:
1. SSH in, `cat /home/mlops/admin_backup_notes.txt`, copy the link.
2. Open the link in a browser on **another device** (your phone on the same Wi-Fi) or run `attack_demo.py`,
   which opens it from "the attacker's laptop".
3. The SOC page and Teams show the real IP, the browser and the language.
To change the link: `export HYDRAPOT_CANARY_URL=...` and run `hp --run`; it notices and rebuilds.
It only shows a real address if the opener can reach this machine; the demo's "laptop" is this machine.

## 7. Rule test (optional, shows the detection rules)
```bash
python3 attack_demo.py --check      # expected vs mapped ATT&CK technique per command
```
Cloud rules (`threat_intel/rules/local_custom/`): T1552.005 metadata API, T1530 S3 copy,
T1619 S3 list, T1136.003 IAM user, T1098.003 policy attach, T1087.004 caller identity.
Sources: Atomic Red Team (Red Canary, MIT) and the AWS CLI reference; credited in the README.

## 8. If something fails
| Symptom | Fix |
|---|---|
| Port 2223 never opens | `tail /mnt/data-partition/n8n/hp_run.log`; `./stop.sh && ./start.sh` |
| No n8n execution | Second run missing; webhook not enabled (section 4); wait 15 s; `ss -ltn | grep 5678` |
| Teams card missing | No internet or wrong `TEAMS_WEBHOOK_URL`; check `data/logs/alert_deliveries.jsonl` for `teams` / `sent` |
| `docker-compose ... ContainerConfig` error | Compose v1 bug on recreate: `docker rm -f honeypot_cowrie_1` then `docker-compose up -d cowrie` |
| SOAR page not in HydraSentinel | Restart the dashboard (section 5) |
| Canary link does not open | The device cannot reach this machine on port 8099; check the IP in `.canary_url` |
| Canary link wrong or old | Re-export `HYDRAPOT_CANARY_URL`, rebuild the pickle (section 3) |
| IOC list empty on the SOC card | API IOC cache; `start.sh` starts the API with `HP_IOC_TTL_SEC=5` |

## 9. Undo after the demo
```bash
cd /mnt/data-partition/honeypot
git checkout threat_intel/                      # webhook, sink and sweep interval back to shipped
# config.yaml: dashboard.show_private_sources: false
demo/stop.sh                                    # stops SOC page, n8n, honeypot
hp --dashboard-stop
```
n8n listens on all interfaces (0.0.0.0:5678): stop it when you are done.

## 10. Playbooks
**Alert playbook:** webhook -> critical? -> enrich from the HydraPoT API (attacker IP, ATT&CK techniques,
IOCs) -> route by ATT&CK tactic (credential access / execution / impact: respond; reconnaissance: log
only) -> AbuseIPDB + VirusTotal -> block the IP (dry run) -> record the rule -> publish to the blocklist
feed -> SOC page -> Microsoft Teams -> report back to HydraPoT (shown on the SOAR page).
**Canary playbook:** webhook -> Teams card (real IP, proxy header, user agent) -> report back.
