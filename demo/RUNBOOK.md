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
   docker-compose up -d --force-recreate cowrie     # Compose v2: docker compose ...
   ```
4. Check it as an attacker would:
   ```bash
   ssh -p 2223 root@127.0.0.1           # password: admin
   ls /home/mlops && cat /home/mlops/admin_backup_notes.txt
   ```
**If you change `HYDRAPOT_CANARY_URL`, rebuild with the manual way** (the link is baked into the pickle).

## 4. Connect the SOAR (webhook)
Three switches, all needed (these are the temporary demo settings, section 9 undoes them):
1. `threat_intel/alerts.yml`: `channels -> webhook -> enabled: true`
2. `threat_intel/rules/alert_sinks.yml`: the sink named `channels` -> `enabled: true`
3. The n8n URL, exported before `hp --run` (`start.sh` does this for you):
   ```bash
   export ALERT_WEBHOOK_URL=http://127.0.0.1:5678/webhook/hydrapot
   ```
   Find it in n8n: first node, "1 - HydraPoT sends the alert", "Production URL".

Two more demo-only settings: `config.yaml` `dashboard.show_private_sources: true` (so attacks from
this machine are not hidden) and `threat_intel/sweeper.py` `SWEEP_INTERVAL_SEC = 15` (shipped: 300).

Teams: put the Power Automate / Teams webhook URL in `keys.env` as `TEAMS_WEBHOOK_URL=...`.
The incident website (SOC page) needs nothing enabled in HydraPoT: n8n posts to it.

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

### Canary trap setup (once, before step 1)
```bash
export HYDRAPOT_CANARY_URL=http://<this-machine-ip>:8099/canary/<random-token>   # start.sh does this
python plugins/cowrie_fs.py && docker-compose up -d --force-recreate cowrie   # bake the link into the pickle (Compose v2: docker compose ...)
n8n import:workflow --input=demo/workflow_canary.json                            # start.sh does this
```
It only shows a real address if the attacker's device can reach this machine. In the demo the
"attacker laptop" is this machine, so the IP shown is this machine's.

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
| Teams card missing | No internet or wrong `TEAMS_WEBHOOK_URL` in `keys.env`; SOC page still works |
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
