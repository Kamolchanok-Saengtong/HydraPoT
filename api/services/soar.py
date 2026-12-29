"""
What HydraPoT is connected to for response (SOAR), whether each connection
is active, and what information it sends there. Served by /api/v1/soar/status.

Everything shown is read from the live configuration and records:
  * threat_intel/alerts.yml              which channels exist and whether they are enabled
  * threat_intel/rules/alert_rules.yml   which alert rules deliver to which output
  * the alerts table                     when HydraPoT last delivered an alert
  * data/logs/soar_actions.jsonl         what a SOAR reports back (Teams card, firewall rule)

No secret is shown; a webhook URL is reduced to its host.
"""
import json
import os

import yaml

from core import storage

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SOAR_LOG = os.path.join(_ROOT, "data", "logs", "soar_actions.jsonl")
DELIVERY_LOG = os.path.join(_ROOT, "data", "logs", "alert_deliveries.jsonl")
RULES_DIR = os.path.join(_ROOT, "threat_intel", "rules")
CHANNELS = os.path.join(_ROOT, "threat_intel", "alerts.yml")



def _yaml(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    except (OSError, yaml.YAMLError):
        return {}


_EVENTS = {}


def _soar():
    """(newest report per alert, firewall events, other events by type) from the SOAR's report-back file."""
    by_key, firewall = {}, []
    _EVENTS.clear()
    try:
        with open(SOAR_LOG, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return by_key, firewall
    for line in lines:
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r.get("type") == "firewall":
            firewall.append(r)
        elif r.get("type") in ("blocklist", "canary", "canary_report"):
            _EVENTS.setdefault(r["type"], []).append(r)
        elif r.get("key"):
            by_key.setdefault(r["key"], {}).update({k: v for k, v in r.items() if v not in (None, "")})
    return by_key, firewall


def _deliveries():
    """{channel: [sent, failed, last_time]} from HydraPoT's own delivery log."""
    out = {}
    try:
        with open(DELIVERY_LOG, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return out
    for line in lines:
        try:
            r = json.loads(line)
        except ValueError:
            continue
        c = out.setdefault(r.get("channel"), [0, 0, 0.0])
        c[0 if r.get("result") == "sent" else 1] += 1
        c[2] = max(c[2], r.get("ts") or 0)
    return out


def _rules_for(sink):
    doc = _yaml(os.path.join(RULES_DIR, "alert_rules.yml"))
    return [r.get("id") for r in (doc.get("rules") or []) if sink in (r.get("notify") or [])]


def _alerts():
    try:
        return storage.query_alerts(limit=500)
    except Exception:
        return []



def soar_status():
    """Every number and flag the Response page shows, from config and records."""
    chans = _yaml(CHANNELS).get("channels") or {}
    soar, firewall = _soar()
    from core import canary as _canary
    feed_ev, canary_ev, canary_rep = _EVENTS.get("blocklist", []), _canary.hits(), []
    from core.config_loader import read_raw
    canary_cfg = read_raw().get("canary") or {}
    alerts = _alerts()
    hook_rules = _rules_for("channels")

    hook_on = bool((chans.get("n8n") or {}).get("enabled"))
    reports = list(soar.values())
    playbook_on = bool(reports)
    # config decides active; the dashboard process need not hold the webhook secret itself
    teams_cfg = bool((chans.get("teams") or {}).get("enabled"))
    teams_soar = sum(1 for r in reports if r.get("teams") == "delivered") + sum(1 for r in canary_rep if r.get("teams") == "delivered")
    teams_on = teams_cfg or teams_soar > 0
    fw_on = bool(firewall)
    deliv = _deliveries()
    sent = [a for a in alerts if a.get("routed_at") and a.get("alert_rule") in hook_rules]
    hook_sent = deliv.get("n8n", [len(sent)])[0]
    teams_own = deliv.get("teams", [0, 0, 0])[0]
    soc_on = bool((chans.get("soc") or {}).get("enabled"))
    soc_sent = deliv.get("soc", [0, 0, 0])[0]
    last = max((a["routed_at"] for a in sent), default=None)
    teams_sent = teams_own + teams_soar
    feed_on = bool(feed_ev)
    feed_total = feed_ev[-1].get("total", 0) if feed_ev else 0
    canary_on = bool(canary_cfg.get("enabled"))
    n_active = sum([hook_on, soc_on, playbook_on, teams_on, fw_on, feed_on, canary_on])

    return {
        "alerts_raised": bool(alerts), "hook_on": hook_on, "hook_rules": hook_rules, "hook_sent": hook_sent,
        "last": last, "playbook_on": playbook_on, "soc_on": soc_on, "soc_sent": soc_sent,
        "teams_cfg": teams_cfg, "teams_on": teams_on, "teams_own": teams_own, "teams_soar": teams_soar,
        "teams_sent": teams_sent, "fw_on": fw_on, "firewall_rules": len(firewall),
        "firewall_last": firewall[-1].get("detail", "") if firewall else "",
        "feed_on": feed_on, "feed_total": feed_total, "canary_on": canary_on,
        "canary_port": canary_cfg.get("port", 8097), "canary_trips": len(canary_ev), "n_active": n_active,
    }
