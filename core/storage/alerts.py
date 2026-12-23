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
                                last_seen, created_at, updated_at, state)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,'new')
            ON CONFLICT(instance, alert_key) DO UPDATE SET
                alert_rule       = excluded.alert_rule,
                detection_rule   = excluded.detection_rule,
                title            = excluded.title,
                severity         = excluded.severity,
                member_count     = excluded.member_count,
                distinct_sources = excluded.distinct_sources,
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
             alert.get("first_seen"), alert.get("last_seen"), now, now))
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
    args += [instance, alert_key]
    with _db.connect(path) as conn:
        cur = conn.execute(
            f"UPDATE alerts SET {', '.join(sets)} "
            f"WHERE instance = ? AND alert_key = ?", args)
        return cur.rowcount > 0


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


def query_alerts(state=None, severity=None, instance=None, unrouted_only=False,
                 limit: int = 500, path: str = DB_PATH) -> list:
    """Alerts, newest activity first. Every filter is optional."""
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
