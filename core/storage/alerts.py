"""The alerts table: detections an analyst acts on, and their triage state."""


from .connection import DB_PATH, _now_iso

# Through the package, not .connection: tests patch storage.connect to keep
# every read and write off the production database.
from core import storage as _db


# ── alerts ───────────────────────────────────────────────────────────────────
# The alert record is a JOIN of two things with different lifetimes:
#   * facts, recomputed from correlation every refresh
#   * analyst state, which exists only here and must survive every refresh
# Every function below exists to keep that line from being crossed.

ALERT_STATES = ("new", "acknowledged", "closed")


def upsert_alert(alert: dict, path: str = DB_PATH) -> str:
    """Insert a new alert, or refresh the FACTS of one already known.

    -> "inserted" | "updated"

    The ON CONFLICT clause deliberately updates only the counted/snapshot
    columns. state, acknowledged_by, acknowledged_at, closed_at, note and
    routed_at are NOT in the update list: re-running the pipeline must never
    un-acknowledge an alert a human has already worked, and a re-render happens
    every few minutes. That omission is the whole point of this function.
    """
    now = _now_iso()
    inst = alert.get("instance") or "default"
    with _db.connect(path) as conn:
        # Asked BEFORE the write, not inferred after it. Comparing created_at
        # to "now" looked equivalent and was wrong: timestamps here have
        # one-second resolution, so two upserts in the same second made an
        # update indistinguishable from an insert -- and routing, which fires
        # on new alerts, would have re-sent an alert on every refresh.
        existed = conn.execute(
            "SELECT 1 FROM alerts WHERE instance=? AND alert_key=?",
            (inst, alert["alert_key"])).fetchone() is not None
        conn.execute(
            """
            INSERT INTO alerts (instance, alert_key, alert_rule, detection_rule,
                                link_type, link_value, title, severity,
                                member_count, distinct_sources, first_seen,
                                last_seen, created_at, updated_at, state, src_ip)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,'new',?)
            ON CONFLICT(instance, alert_key) DO UPDATE SET
                alert_rule       = excluded.alert_rule,
                detection_rule   = excluded.detection_rule,
                title            = excluded.title,
                severity         = excluded.severity,
                member_count     = excluded.member_count,
                distinct_sources = excluded.distinct_sources,
                src_ip           = excluded.src_ip,
                -- COALESCE guards: SQLite's scalar MIN/MAX return NULL if
                -- ANY argument is NULL, so min(NULL, '2019-08-05') is NULL --
                -- a refresh would erase a timestamp it was meant to widen.
                first_seen       = MIN(COALESCE(alerts.first_seen, excluded.first_seen),
                                       COALESCE(excluded.first_seen, alerts.first_seen)),
                last_seen        = MAX(COALESCE(alerts.last_seen, excluded.last_seen),
                                       COALESCE(excluded.last_seen, alerts.last_seen)),
                updated_at       = excluded.updated_at
            """,
            (inst, alert["alert_key"], alert.get("alert_rule"),
             alert.get("detection_rule"), alert.get("link_type"),
             alert.get("link_value"), alert.get("title"), alert.get("severity"),
             alert.get("member_count"), alert.get("distinct_sources"),
             alert.get("first_seen"), alert.get("last_seen"), now, now,
             alert.get("src_ip")))
    return "updated" if existed else "inserted"


def set_alert_state(alert_key: str, state: str, instance: str = "default",
                    by: str = None, note: str = None,
                    path: str = DB_PATH) -> bool:
    """Move an alert through its lifecycle. -> True if a row changed.

    Timestamps are written for the transition that actually happened rather
    than blanket-stamped: acknowledging sets acknowledged_*, closing sets
    closed_at, and reopening (back to "new") CLEARS both, so a reopened alert
    does not carry a stale "closed 3 days ago" beside an open state.
    """
    sets, args = _state_sets(state, by, note)
    args += [instance, alert_key]
    with _db.connect(path) as conn:
        cur = conn.execute(
            f"UPDATE alerts SET {', '.join(sets)} "
            f"WHERE instance = ? AND alert_key = ?", args)
        return cur.rowcount > 0


def set_group_state(alert_rule: str, src_ip: str, state: str,
                    instance: str = "default", by: str = None, note: str = None,
                    only_state: str = None, path: str = DB_PATH) -> int:
    """Move every alert one source raised under one rule at once. -> rows changed.

    A bot that varies its commands raises a new alert per session; triaging
    thousands of them one by one is not triage. only_state limits it to the
    members in that state, so "acknowledge" does not reopen closed ones.
    """
    sets, args = _state_sets(state, by, note)
    where, wargs = ["instance = ?", "alert_rule = ?", "src_ip = ?", "state != ?"], \
        [instance, alert_rule, src_ip, state]
    if only_state:
        where.append("state = ?")
        wargs.append(only_state)
    with _db.connect(path) as conn:
        cur = conn.execute(f"UPDATE alerts SET {', '.join(sets)} WHERE {' AND '.join(where)}",
                           args + wargs)
        return cur.rowcount


def _state_sets(state, by, note):
    if state not in ALERT_STATES:
        raise ValueError(f"state must be one of {list(ALERT_STATES)}, got {state!r}")
    now = _now_iso()
    sets = ["state = ?", "updated_at = ?"]
    args = [state, now]
    if state == "acknowledged":
        sets += ["acknowledged_by = ?", "acknowledged_at = ?"]
        args += [by, now]
    elif state == "closed":
        sets.append("closed_at = ?")
        args.append(now)
    else:                       # reopened
        sets += ["acknowledged_by = NULL", "acknowledged_at = NULL",
                 "closed_at = NULL"]
    if note is not None:
        sets.append("note = ?")
        args.append(note)
    return sets, args


def mark_alert_routed(alert_key: str, instance: str = "default",
                      path: str = DB_PATH) -> bool:
    """Stamp a successful delivery. Only ever set AFTER a sink reports success,
    so a failed send leaves routed_at NULL and the alert is retried rather than
    silently dropped."""
    with _db.connect(path) as conn:
        cur = conn.execute(
            "UPDATE alerts SET routed_at = ? WHERE instance = ? AND alert_key = ?",
            (_now_iso(), instance, alert_key))
        return cur.rowcount > 0


# One attacker under one rule: the same grouping as query_alert_groups, so the
# push messages and the dashboard's groups always agree.
_GROUP_OF = "COALESCE(src_ip, 'key:' || alert_key)"


def _group_args(alert: dict) -> tuple:
    return (alert.get("instance", "default"), alert.get("alert_rule"),
            alert.get("src_ip") or "key:" + alert["alert_key"])


def mark_group_notified(alert: dict, path: str = DB_PATH) -> int:
    """A push message went out for this alert's group: every delivered alert of
    the group it covered is stamped, so the next update counts only the rest."""
    with _db.connect(path) as conn:
        cur = conn.execute(
            f"UPDATE alerts SET notified_at = ? WHERE instance = ? AND alert_rule IS ? "
            f"AND {_GROUP_OF} = ? AND notified_at IS NULL AND routed_at IS NOT NULL",
            (_now_iso(),) + _group_args(alert))
        return cur.rowcount


def group_notice(alert: dict, path: str = DB_PATH) -> tuple:
    """(when the group last had a push message or None, how many of its alerts
    were delivered since then without one). Read before deciding to send."""
    where = f"instance = ? AND alert_rule IS ? AND {_GROUP_OF} = ?"
    with _db.connect(path) as conn:
        last = conn.execute(f"SELECT MAX(notified_at) FROM alerts WHERE {where}",
                            _group_args(alert)).fetchone()[0]
        if last is None:
            return None, 0
        folded = conn.execute(
            f"SELECT COUNT(*) FROM alerts WHERE {where} "
            f"AND notified_at IS NULL AND routed_at IS NOT NULL",
            _group_args(alert)).fetchone()[0]
    return last, folded


def groups_with_folded(instance: str = "default", before: str = None,
                       path: str = DB_PATH) -> list:
    """The newest folded alert of each group whose last push message is older
    than `before`: they still owe the "still active" update even if the group
    has gone quiet since."""
    with _db.connect(path) as conn:
        rows = conn.execute(f"""
            WITH g AS (
                SELECT alert_rule, {_GROUP_OF} AS grp, MAX(notified_at) AS last
                FROM alerts WHERE instance = ? GROUP BY alert_rule, grp
                HAVING last IS NOT NULL AND last <= ?)
            SELECT a.* FROM alerts a JOIN g ON a.alert_rule IS g.alert_rule
                AND COALESCE(a.src_ip, 'key:' || a.alert_key) = g.grp
            WHERE a.instance = ? AND a.notified_at IS NULL AND a.routed_at IS NOT NULL
            ORDER BY a.routed_at DESC""", (instance, before, instance)).fetchall()
    newest = {}
    for r in rows:
        r = dict(r)
        newest.setdefault((r["alert_rule"], r["src_ip"] or "key:" + r["alert_key"]), r)
    return list(newest.values())


def query_alerts(state=None, severity=None, instance=None, unrouted_only=False,
                 limit: int = 500, alert_rule=None, src_ip=None,
                 path: str = DB_PATH) -> list:
    """Alerts, newest activity first. Every filter is optional; alert_rule and
    src_ip together are one group's members."""
    where, args = [], []
    if alert_rule:
        where.append("alert_rule = ?")
        args.append(alert_rule)
    if src_ip:
        where.append("src_ip = ?")
        args.append(src_ip)
    if state:
        where.append("state = ?")
        args.append(state)
    if severity:
        where.append("severity = ?")
        args.append(severity)
    if instance and instance != "all":
        where.append("instance = ?")
        args.append(instance)
    if unrouted_only:
        where.append("routed_at IS NULL")
    sql = "SELECT * FROM alerts"
    if where:
        sql += " WHERE " + " AND ".join(where)
    # COALESCE so an alert whose activity has no timestamp still sorts by when
    # the record was made, instead of sinking below everything.
    sql += " ORDER BY COALESCE(last_seen, updated_at) DESC LIMIT ?"
    args.append(limit)
    with _db.connect(path) as conn:
        return [dict(r) for r in conn.execute(sql, args)]


def get_alert(alert_key: str, instance: str = "default", path: str = DB_PATH):
    with _db.connect(path) as conn:
        row = conn.execute("SELECT * FROM alerts WHERE instance=? AND alert_key=?",
                           (instance, alert_key)).fetchone()
        return dict(row) if row else None


def alert_counts(instance=None, path: str = DB_PATH) -> dict:
    """{state: n} for the UI's triage filters, counted in SQL rather than by
    pulling every row back and len()-ing it in Python."""
    sql = "SELECT state, COUNT(*) n FROM alerts"
    args = []
    if instance and instance != "all":
        sql += " WHERE instance = ?"
        args.append(instance)
    sql += " GROUP BY state"
    with _db.connect(path) as conn:
        return {r["state"]: r["n"] for r in conn.execute(sql, args)}


# Worst first. Unrated sorts below every rated level, as on the summary page.
_SEV_ORDER = ("critical", "high", "medium", "low", "info")
_SEV_RANK_SQL = "CASE severity " + " ".join(
    f"WHEN '{s}' THEN {i}" for i, s in enumerate(_SEV_ORDER)) + f" ELSE {len(_SEV_ORDER)} END"


def query_alert_groups(state=None, severity=None, instance=None, since_ts=None,
                       limit: int = 500, path: str = DB_PATH) -> list:
    """Alerts folded per (rule, source), newest activity first.

    One source behind one rule is one incident however many alerts it raised:
    a bot that varies its commands makes a new correlation key every session.
    An alert with several sources (src_ip NULL) stays a group of its own.
    Filters apply to the members, so the open tab counts only open members.
    """
    where, args = [], []
    if state:
        where.append("state = ?")
        args.append(state)
    if severity:
        where.append("severity = ?")
        args.append(severity)
    if instance and instance != "all":
        where.append("instance = ?")
        args.append(instance)
    if since_ts:
        where.append("COALESCE(last_seen, updated_at) >= ?")
        args.append(since_ts)
    sql = f"""
        SELECT instance, alert_rule, src_ip,
               COUNT(*)                                  AS alert_count,
               MIN({_SEV_RANK_SQL})                      AS sev_rank,
               SUM(COALESCE(member_count, 0))            AS sessions,
               MIN(first_seen)                           AS first_seen,
               MAX(last_seen)                            AS last_seen,
               MAX(COALESCE(last_seen, updated_at))      AS active_at,
               SUM(state = 'new')                        AS n_new,
               SUM(state = 'acknowledged')               AS n_acknowledged,
               SUM(state = 'closed')                     AS n_closed,
               MAX(title)                                AS title,
               MAX(alert_key)                            AS any_key
        FROM alerts {"WHERE " + " AND ".join(where) if where else ""}
        GROUP BY instance, alert_rule, COALESCE(src_ip, 'key:' || alert_key)
        ORDER BY active_at DESC LIMIT ?"""
    args.append(limit)
    out = []
    with _db.connect(path) as conn:
        for r in conn.execute(sql, args):
            g = dict(r)
            rank = g.pop("sev_rank")
            g["severity"] = _SEV_ORDER[rank] if rank < len(_SEV_ORDER) else None
            g["states"] = {s: g.pop(f"n_{s}") for s in ALERT_STATES}
            # The group's state is its most urgent member's.
            g["state"] = next(s for s in ALERT_STATES if g["states"][s]) if g["alert_count"] else None
            # A one-alert group is that alert; its key is what the detail view opens.
            key = g.pop("any_key")
            g["alert_key"] = key if g["alert_count"] == 1 else None
            out.append(g)
    return out
