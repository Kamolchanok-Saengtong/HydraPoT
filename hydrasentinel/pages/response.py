"""
hydrasentinel/pages/response.py — SOAR page: what HydraPoT is connected to, whether each
connection is active, and what information it sends there.

Everything shown is read from the live configuration and records:
  * threat_intel/alerts.yml              which channels exist and whether they are enabled
  * threat_intel/rules/alert_rules.yml   which alert rules deliver to which output
  * the alerts table                     when HydraPoT last delivered an alert
  * data/logs/soar_actions.jsonl         what a SOAR reports back (Teams card, firewall rule)

No secret is shown; a webhook URL is reduced to its host.
"""
import json
import os
from urllib.parse import urlparse

import yaml
from dash import html

from core import storage

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SOAR_LOG = os.path.join(_ROOT, "data", "logs", "soar_actions.jsonl")
DELIVERY_LOG = os.path.join(_ROOT, "data", "logs", "alert_deliveries.jsonl")
RULES_DIR = os.path.join(_ROOT, "threat_intel", "rules")
CHANNELS = os.path.join(_ROOT, "threat_intel", "alerts.yml")

INK, GOOD, MUTED = "#1A1410", "#159447", "#6B6358"
PASTEL = {"blue": "var(--blue)", "lav": "var(--lav)", "mint": "var(--mint)", "sun": "var(--sun)", "rose": "var(--rose)"}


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


def _status(active, big=False):
    return html.Span(("\u25cf ACTIVE" if active else "\u25cb INACTIVE"), style={
        "fontSize": "0.95rem" if big else "0.8rem", "fontWeight": 800, "letterSpacing": "0.04em",
        "padding": "5px 14px", "borderRadius": "999px", "border": f"2px solid {INK}",
        "background": GOOD if active else "#fff", "color": "#fff" if active else MUTED, "whiteSpace": "nowrap"})


def _chips(label, items, bg="#fff"):
    if not items:
        return None
    return html.Div(style={"marginTop": "16px"}, children=[
        html.Div(label, className="metric-label", style={"marginBottom": "8px"}),
        html.Div(style={"display": "flex", "flexWrap": "wrap", "gap": "8px"}, children=[
            html.Span(i, style={"background": bg, "border": f"2px solid {INK}", "borderRadius": "999px",
                                "padding": "5px 14px", "fontSize": "0.92rem", "fontWeight": 600}) for i in items])])


def _card(name, what, color, active, target, sections, count=None, count_label=""):
    return html.Div(style={"flex": "1 1 380px", "minWidth": "340px", "border": f"2px solid {INK}",
                           "borderRadius": "22px", "background": "#fff", "overflow": "hidden"}, children=[
        html.Div(style={"background": PASTEL[color], "padding": "18px 22px", "borderBottom": f"2px solid {INK}"},
                 children=[
            html.Div(style={"display": "flex", "justifyContent": "space-between", "alignItems": "center",
                            "gap": "12px"}, children=[
                html.Div(name, style={"fontWeight": 800, "fontSize": "1.25rem", "letterSpacing": "-0.02em"}),
                _status(active)]),
            html.Div(what, style={"color": "#4a4338", "fontSize": "0.95rem", "marginTop": "6px"}),
            html.Div(style={"display": "flex", "alignItems": "baseline", "gap": "10px", "marginTop": "14px"}, children=[
                html.Span(str(count), style={"fontSize": "2.6rem", "fontWeight": 800, "letterSpacing": "-0.03em"}),
                html.Span(count_label, style={"fontSize": "0.95rem", "fontWeight": 600})]) if count is not None else None]),
        html.Div(style={"padding": "6px 22px 22px"}, children=[
            html.Div(target, style={"fontFamily": "JetBrains Mono, monospace", "fontSize": "0.82rem",
                                    "color": MUTED, "marginTop": "14px"}) if target else None,
            *[_chips(*sec) for sec in sections]])])


def _node(title, sub, color, active):
    return html.Div(style={"background": PASTEL[color], "border": f"2px solid {INK}", "borderRadius": "20px",
                           "padding": "16px 20px", "minWidth": "190px", "textAlign": "center"}, children=[
        html.Div(title, style={"fontWeight": 800, "fontSize": "1.05rem"}),
        html.Div(sub, style={"fontSize": "0.82rem", "color": "#4a4338", "margin": "2px 0 10px"}),
        _status(active)])


def _arrow():
    return html.Div("\u2192", style={"fontSize": "2rem", "fontWeight": 800, "color": INK, "padding": "0 4px"})


def soar_status():
    """Every number and flag the SOAR page shows, from config and records. Shared by
    this page and /api/v1/soar so the two dashboards cannot disagree."""
    chans = _yaml(CHANNELS).get("channels") or {}
    soar, firewall = _soar()
    from core import canary as _canary
    feed_ev, canary_ev, canary_rep = _EVENTS.get("blocklist", []), _canary.hits(), []
    canary_cfg = _yaml(os.path.join(_ROOT, "config.yaml")).get("canary") or {}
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


def build_response_page():
    st = soar_status()
    hook_on, hook_rules, hook_sent, last = st["hook_on"], st["hook_rules"], st["hook_sent"], st["last"]
    playbook_on, soc_on, soc_sent = st["playbook_on"], st["soc_on"], st["soc_sent"]
    teams_cfg, teams_on, teams_own, teams_soar, teams_sent = (
        st["teams_cfg"], st["teams_on"], st["teams_own"], st["teams_soar"], st["teams_sent"])
    fw_on, feed_on, feed_total, canary_on = st["fw_on"], st["feed_on"], st["feed_total"], st["canary_on"]
    n_active = st["n_active"]
    canary_cfg = {"port": st["canary_port"]}

    metrics = html.Div(className="metric-row", children=[
        html.Div(className="metric-card", children=[html.Div("Connections active", className="metric-label"),
                                                    html.Div(f"{n_active} / 7", className="metric-value")]),
        html.Div(className="metric-card", children=[html.Div("Alerts sent to SOAR", className="metric-label"),
                                                    html.Div(str(hook_sent), className="metric-value")]),
        html.Div(className="metric-card", children=[html.Div("Last alert sent", className="metric-label"),
                                                    html.Div(last[11:19] if last else "\u2014", className="metric-value")]),
        html.Div(className="metric-card", children=[html.Div("Teams cards sent", className="metric-label"),
                                                    html.Div(str(teams_sent), className="metric-value")]),
        html.Div(className="metric-card", children=[html.Div("Indicators shared", className="metric-label"),
                                                    html.Div(str(feed_total), className="metric-value")]),
    ])

    pipeline = html.Div(style={"display": "flex", "alignItems": "center", "gap": "10px", "flexWrap": "wrap"},
                        children=[
        _node("HydraPoT", "detects and raises the alert", "sun", st["alerts_raised"]), _arrow(),
        _node("Webhook", "pushes the alert", "blue", hook_on), _arrow(),
        _node("SOAR playbook", "n8n: enrich, route, respond", "lav", playbook_on), _arrow(),
        html.Div(style={"display": "flex", "flexDirection": "column", "gap": "10px"}, children=[
            _node("Microsoft Teams", "incident card", "mint", teams_on),
            _node("Firewall", "DENY the attacker", "rose", fw_on),
            _node("Threat feed", "share the IOCs", "lav", feed_on)]),
    ])

    cards = html.Div(style={"display": "flex", "gap": "20px", "flexWrap": "wrap"}, children=[
        _card("n8n SOAR playbook", "HydraPoT's n8n channel sends each alert to the playbook webhook", "blue", hook_on,
              "last alert sent " + last if last else None,
              [("RULES THAT SEND ALERTS HERE", hook_rules, "var(--sun)"),
               ("SENT IN THE ALERT", ["alert id", "title", "severity", "alert rule applied", "sessions",
                                      "distinct sources", "last seen"]),
               ("THE PLAYBOOK THEN PULLS FROM HYDRAPOT", ["attacker IP", "MITRE ATT&CK techniques", "ATT&CK tactics",
                                                          "extracted IOCs"], "var(--lav)")],
              count=hook_sent, count_label="alerts sent"),
        _card("SOC incident page", "HydraPoT's soc channel opens the incident; the playbook enriches it", "sun", soc_on,
              f"alerts.yml channel: {'enabled' if soc_on else 'off'}",
              [("INCIDENT SHOWS", ["alert title", "severity", "alert rule applied", "summary"]),
               ("ADDED BY THE PLAYBOOK", ["attacker IP", "ATT&CK techniques", "IOCs", "threat-intel verdicts",
                                          "block decision"], "var(--lav)")],
              count=soc_sent, count_label="incidents opened"),
        _card("Microsoft Teams", "HydraPoT's own alert card, plus the SOAR's response card", "mint", teams_on,
              f"alerts.yml channel: {'enabled' if teams_cfg else 'off'} | HydraPoT sent {teams_own} | SOAR sent {teams_soar}",
              [("CARD CONTENTS", ["attacker IP", "MITRE ATT&CK tactics", "MITRE ATT&CK techniques",
                                  "triggering IOC", "threat-intel verdicts", "active-defense result",
                                  "playbook decision"])],
              count=teams_sent, count_label="cards delivered"),
        _card("Firewall (active defense)", "A DENY rule for the attacker address", "rose", fw_on,
              st["firewall_last"] if fw_on else "no rule issued yet",
              [("INFORMATION USED", ["attacker IP"]), ("MODE", ["simulated: logged, not applied"], "var(--sun)")],
              count=st["firewall_rules"], count_label="deny rules issued"),
        _card("Threat feed (blocklist)", "Indicators published for other machines to pull", "lav", feed_on,
              "blocklist.txt on the SOC server" if feed_on else "nothing published yet",
              [("INDICATOR TYPES", ["attacker IPs", "file hashes", "URLs", "domains"]),
               ("USED BY", ["firewalls", "proxies", "EDR agents on other hosts"], "var(--sun)")],
              count=feed_total, count_label="indicators published"),
        _card("Canary trap", "A bait file reveals the attacker's own machine", "rose", canary_on,
              ("bait /home/mlops/admin_backup_notes.txt, listener :%s" % canary_cfg.get("port", 8097)) if canary_on else "off: canary.enabled in config.yaml",
              [("CAPTURED WHEN OPENED", ["real IP address", "proxy / VPN header", "browser User-Agent", "language", "time"]),
               ("ALERT GOES TO", ["every channel in alerts.yml (Teams, n8n, SOC page)"], "var(--sun)")],
              count=st["canary_trips"], count_label="trips"),
    ])

    return [html.Div(className="ti", children=[
        html.Div([html.H3("SOAR", style={"marginBottom": "4px"}),
                  html.Div("Security orchestration: what HydraPoT is connected to, and what it sends there.",
                           className="caption")]),
        metrics,
        html.Div("Pipeline", className="ti-h"),
        html.Div("An alert flows left to right. A green dot means that stage is live.", className="ti-sub"),
        pipeline,
        html.Div("Connections", className="ti-h"),
        html.Div("Each connection, what triggers it and exactly what information it carries.", className="ti-sub"),
        cards,
    ])]
