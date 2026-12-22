"""The Overview page as data: everything the dashboard's first screen shows.

One window drives every number (load_overview resolves it), so the counts,
the timeline and the operational panels cannot disagree. Facts only: severity
comes from the detection layer, never from here.
"""
import pandas as pd

from core.geoip import _load_geo_reader, geolocate
from hydrasentinel.cost import estimate_savings
from hydrasentinel.data import (get_sensor_summary, is_experiment_row, load_alert_counts,
                                load_alerts, load_all, load_auth_log, load_overview)

AGENT_LABEL = {"cowrie": "Cowrie (Traditional)", "on_device": "On-device LLM", "cloud": "Cloud LLM"}
AGENT_COLOR = {"cowrie": "#F6CF5C", "on_device": "#F5B21B", "cloud": "#C45A0A"}
OTHER_COLOR = "#6F685C"

# Open alerts sent with the page; the Investigation page has the rest.
ALERT_ROWS = 12


def _inputs(instance, rng):
    """(overview, df, auth entries, sensors, any data at all, note)."""
    df_all = load_all()
    auth_entries = load_auth_log()
    sensors = get_sensor_summary()          # before filtering, so every sensor stays listed
    overview = load_overview(preset=rng, instance=instance)
    win = overview["window"]
    df = df_all
    if instance and not df.empty:
        df = df[df["instance"] == instance]
        auth_entries = [a for a in auth_entries if a.get("instance") == instance]
    # Logins get the same window as commands, or the funnel and the operational
    # numbers would answer the same question twice with two answers.
    auth_entries = [a for a in auth_entries
                    if a.get("timestamp") and win["start"] <= a["timestamp"] <= win["end"]
                    and not is_experiment_row(a)]
    if not df.empty and "timestamp" in df.columns:
        df = df[(df["timestamp"] >= pd.Timestamp(win["start"])) &
                (df["timestamp"] <= pd.Timestamp(win["end"]))]
    note = None if not df.empty else f"No activity between {win['start']} and {win['end']}."
    return overview, df, auth_entries, sensors, not df_all.empty, note


def _alert_state(instance):
    """(counts by state, open alerts worst first)."""
    from hydrasentinel.investigation import SEVERITY_RANK, UNRATED_RANK
    counts = load_alert_counts(instance)
    open_alerts = [a for a in load_alerts(instance) if a.get("state") in ("new", "acknowledged")]
    # Unrated sorts below every rated level: the ruleset had nothing to read,
    # which is neither safety nor danger.
    open_alerts.sort(key=lambda a: (-SEVERITY_RANK.get(a.get("severity"), UNRATED_RANK),
                                    a.get("last_seen") or ""))     # higher rank = worse
    return counts, open_alerts


def _intel_rows(df):
    """FI band -> the agent that answered most of it, measured from the log."""
    rows = []
    for band, mask in (("0 – 1", df["fi_score"] <= 1), ("2", df["fi_score"] == 2), ("3 – 4", df["fi_score"] >= 3)):
        sub = df[mask]
        if sub.empty:
            continue
        agent = sub["agent"].value_counts().index[0]
        rows.append({"band": band, "agent": agent, "agent_label": AGENT_LABEL.get(agent, agent),
                     "color": AGENT_COLOR.get(agent, OTHER_COLOR), "commands": int(len(sub)),
                     "pct": len(sub) / len(df) * 100})
    return rows


def _auth(entries):
    if not entries:
        return None
    a = pd.DataFrame(entries)
    pw = a[a["auth_type"] == "password"] if "auth_type" in a.columns else a
    top = lambda col: ([[str(k), int(v)] for k, v in pw[col].value_counts().items()]
                       if col in pw.columns else [])
    return {
        "users": top("username"),
        "passwords": top("password"),
        "unique": int(pw.groupby(["username", "password"]).ngroups) if {"username", "password"} <= set(pw.columns) else 0,
        "probes": int((a["auth_type"] == "tcp_connect").sum()) if "auth_type" in a.columns else 0,
        "attempts": int(len(pw)),
        "src_ips": int(a["src_ip"].nunique()) if "src_ip" in a.columns else 0,
    }


def _origins(df):
    """Commands per country, for the map. Countries rather than points: several
    addresses commonly resolve to one, and a shaded country reads instantly."""
    # public_ip is set only behind NAT; elsewhere the source address is src_ip.
    ips = df["public_ip"].fillna(df["src_ip"]) if "public_ip" in df.columns else df["src_ip"]
    counts = ips.value_counts()
    by_country: dict = {}
    sources = 0
    for ip, n in counts.items():
        geo = geolocate(ip)
        if not geo or not geo.get("country"):
            continue
        sources += 1
        c = by_country.setdefault(geo["country"], {"country": geo["country"], "commands": 0, "sources": 0})
        c["commands"] += int(n)
        c["sources"] += 1
    countries = sorted(by_country.values(), key=lambda c: -c["commands"])
    if countries:
        msg = None
    elif _load_geo_reader() is None:
        msg = "geoip.mmdb is missing: the download on dashboard start did not complete (offline?)."
    else:
        msg = "No source in this window has a public, geolocatable address."
    return {"countries": countries, "geolocated": sources, "message": msg}


def _no_data():
    try:
        from core import storage
        from core.config_loader import load_config
        conn = storage.connect_readonly()
        try:
            total = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        finally:
            conn.close()
        cfg = load_config()
        return {"total": total, "ssh": f"ssh {cfg.agents.cowrie.username}@{cfg.honeypot.host} -p {cfg.honeypot.port}"}
    except Exception:
        return {"total": 0, "ssh": None}


def summary_view(instance=None, rng="ALL"):
    overview, df, auth_entries, sensors, any_data, note = _inputs(instance, rng)
    out = {"window": rng, "sensors": len(sensors), "any_data": any_data, "range_note": note, "overview": overview}
    if not any_data:
        out["no_data"] = _no_data()
        return out
    if df.empty:
        out["empty_window"] = True          # data exists, just not in this window
        return out
    counts, open_alerts = _alert_state(instance)
    vc = df["agent"].value_counts()
    out.update({
        "map": _origins(df),
        "alerts": {"counts": counts, "open": open_alerts[:ALERT_ROWS], "more": max(0, len(open_alerts) - ALERT_ROWS)},
        "high_impact": int((df["fi_score"] >= 3).sum()),
        "commands": int(len(df)),
        "savings": {k: float(v) for k, v in estimate_savings(df).items()},
        "intel": _intel_rows(df),
        "agents": {"legend": [{"label": AGENT_LABEL.get(a, a), "color": AGENT_COLOR.get(a, OTHER_COLOR),
                               "pct": n / len(df) * 100} for a, n in vc.items()],
                   "sessions": int(df["session_id"].nunique())},
        "auth": _auth(auth_entries),
    })
    return out
