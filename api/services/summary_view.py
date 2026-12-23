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
# Sessions and sources sent per ranking. The page shows the top few; sending
# every one made the response 58 MB at a million rows (157k sessions), and
# encoding and parsing it, not computing it, was what took seconds.
TOP_ROWS = 100


def _trim(overview):
    """The overview with its long lists cut to what the page can show, plus the
    true totals. A copy: the cached overview is shared with other callers."""
    s = overview.get("sessions") or []
    rankings = (
        sorted(s, key=lambda x: (-x.get("technique_count", 0), -x.get("tactic_count", 0), -x.get("commands", 0))),
        sorted(s, key=lambda x: -x.get("commands", 0)),
        sorted(s, key=lambda x: x.get("last_seen") or "", reverse=True),
    )
    keep, seen = [], set()
    for ranked in rankings:
        for x in ranked[:TOP_ROWS]:
            if x.get("session_id") not in seen:
                seen.add(x.get("session_id")); keep.append(x)
    ips = overview.get("source_ips") or []
    return {**overview, "sessions": keep, "sessions_total": len(s),
            "source_ips": sorted(ips, key=lambda x: -x.get("commands", 0))[:TOP_ROWS], "source_ips_total": len(ips)}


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
    """(counts by state, EVERY open alert worst first).

    Every open alert, not the newest 200: with thousands open, a capped read
    made the headline say 200 and could pick a "worst" that was not."""
    from core import storage
    from hydrasentinel.investigation import SEVERITY_RANK, UNRATED_RANK
    counts = load_alert_counts(instance)
    inst = instance or "default"
    open_alerts = [a for st in ("new", "acknowledged")
                   for a in storage.query_alerts(state=st, instance=inst, limit=1_000_000)]
    # Newest first within a severity, then worst severity first (stable sort).
    # Unrated sorts below every rated level: the ruleset had nothing to read,
    # which is neither safety nor danger.
    open_alerts.sort(key=lambda a: a.get("last_seen") or "", reverse=True)
    open_alerts.sort(key=lambda a: -SEVERITY_RANK.get(a.get("severity"), UNRATED_RANK))     # higher rank = worse
    return counts, open_alerts


def _by_severity(alerts):
    out: dict = {}
    for a in alerts:
        k = (a.get("severity") or "unrated").lower()
        out[k] = out.get(k, 0) + 1
    return out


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
        import ipaddress
        def _local(ip):
            try:
                a = ipaddress.ip_address(str(ip))
                return a.is_private or a.is_loopback or a.is_link_local
            except ValueError:
                return False
        local = [ip for ip in counts.index if _local(ip)]
        if local and len(local) == len(counts):
            eg = ", ".join(map(str, local[:2]))
            msg = (f"Every source here is a local or private address ({eg}), so none has a country. "
                   "That is usually your own testing; attackers from the internet will shade the map.")
        else:
            msg = "No source in this window has a public, geolocatable address."
    return {"countries": countries, "geolocated": sources, "message": msg}


def _no_data():
    try:
        from core import storage
        from core.config_loader import load_config
        with storage.connect_readonly() as conn:
            total = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
            by_ip = conn.execute("SELECT src_ip, COUNT(*) FROM sessions GROUP BY src_ip").fetchall()
        # Rows from loopback/private/test addresses are stored but kept out of
        # every number. Say so, or an operator's own test looks like it was lost.
        hidden = [(ip, n) for ip, n in by_ip if storage.is_experiment_ip(str(ip or ""))]
        cfg = load_config()
        return {"total": total, "hidden": sum(n for _, n in hidden),
                "hidden_from": [str(ip) for ip, _ in sorted(hidden, key=lambda x: -x[1])[:3]],
                "port": cfg.honeypot.port}
    except Exception:
        return {"total": 0, "hidden": 0, "hidden_from": [], "port": None}


_summary_cache: dict = {}


def summary_view(instance=None, rng="ALL"):
    """Cached like the data under it: during a flood every open tab asks for
    this every few seconds, and building it scans the whole window."""
    from hydrasentinel.data import _swr
    return _swr(_summary_cache, (instance or "all", rng), lambda: _build(instance, rng))


def _build(instance, rng):
    overview, df, auth_entries, sensors, any_data, note = _inputs(instance, rng)
    out = {"window": rng, "sensors": len(sensors), "any_data": any_data, "range_note": note, "overview": _trim(overview)}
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
        "alerts": {"counts": counts, "open": open_alerts[:ALERT_ROWS], "more": max(0, len(open_alerts) - ALERT_ROWS),
                   "by_severity": _by_severity(open_alerts)},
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
