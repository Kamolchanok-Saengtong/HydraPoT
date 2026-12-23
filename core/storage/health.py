"""Runtime heartbeats and counters shared by the honeypot and the dashboard."""

from datetime import datetime, timedelta

from .connection import DB_PATH, _now_iso

# Through the package, not .connection: tests patch storage.connect to keep
# every read and write off the production database.
from core import storage as _db


# ── runtime health & counters ────────────────────────────────────────────────
# Written by the honeypot process, read by the API process. See the two table
# definitions in SCHEMA for why this goes through the database at all.
#
# Every function here swallows its own failures. These are diagnostics: losing
# a heartbeat must never take down the thing it was reporting on.

def record_health(component: str, ok: bool, detail: str = None,
                  instance: str = "default", path: str = DB_PATH) -> None:
    """Upsert one component's heartbeat. Called by whoever owns the work."""
    try:
        with _db.connect(path) as conn:
            conn.execute(
                """INSERT INTO runtime_health (instance, component, updated_at, ok, detail)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(instance, component) DO UPDATE SET
                       updated_at = excluded.updated_at,
                       ok         = excluded.ok,
                       detail     = excluded.detail""",
                (instance, component, _now_iso(), 1 if ok else 0, detail))
    except Exception:
        pass


def read_health(instance: str = "default", path: str = DB_PATH) -> dict:
    """-> {component: {"ok", "detail", "updated_at", "age_sec"}}.

    `age_sec` is the point of this table: the caller needs to distinguish a
    component reporting healthy a second ago from the same row left behind by
    a process that died.
    """
    out = {}
    try:
        with _db.connect(path) as conn:
            rows = conn.execute(
                "SELECT * FROM runtime_health WHERE instance = ?",
                (instance,)).fetchall()
    except Exception:
        return out
    now = datetime.now()
    for r in rows:
        try:
            stamp = datetime.fromisoformat(r["updated_at"])
        except (TypeError, ValueError):
            stamp = None
        out[r["component"]] = {
            "ok": bool(r["ok"]),
            "detail": r["detail"],
            "updated_at": r["updated_at"],
            "age_sec": int((now - stamp).total_seconds()) if stamp else None,
        }
    return out


def bump_counter(name: str, instance: str = "default", when=None,
                 path: str = DB_PATH) -> None:
    """Add one to this hour's bucket for `name`."""
    hour = (when or datetime.now()).strftime("%Y-%m-%d %H")
    try:
        with _db.connect(path) as conn:
            conn.execute(
                """INSERT INTO runtime_counters (instance, name, hour, n)
                   VALUES (?, ?, ?, 1)
                   ON CONFLICT(instance, name, hour) DO UPDATE SET n = n + 1""",
                (instance, name, hour))
    except Exception:
        pass


def counter_total(name: str, hours: int = 1, instance: str = "default",
                  path: str = DB_PATH) -> int:
    """Sum of `name` over the last `hours` hourly buckets, this one included.

    Measured from the wall clock, unlike the aggregation windows elsewhere:
    this asks "is the system sick RIGHT NOW", so an imported 2019 corpus is
    exactly what it should report zero for.
    """
    now = datetime.now()
    wanted = [(now - timedelta(hours=h)).strftime("%Y-%m-%d %H")
              for h in range(max(1, hours))]
    try:
        with _db.connect(path) as conn:
            marks = ",".join("?" * len(wanted))
            row = conn.execute(
                f"""SELECT COALESCE(SUM(n), 0) AS total FROM runtime_counters
                    WHERE instance = ? AND name = ? AND hour IN ({marks})""",
                (instance, name, *wanted)).fetchone()
        return int(row["total"])
    except Exception:
        return 0


def db_writable(path: str = DB_PATH) -> bool:
    """Can we actually WRITE, not merely read?

    A full disk, a read-only mount or a stale WAL lock all leave SELECT
    working while every INSERT fails -- which is the shape of outage where a
    honeypot keeps answering attackers and silently records none of it.
    Writes to runtime_health rather than to a real table, so the probe never
    pollutes the data it is checking on.
    """
    try:
        record_health("_probe", True, "write check", path=path)
        with _db.connect(path) as conn:
            conn.execute("DELETE FROM runtime_health WHERE component = '_probe'")
        return True
    except Exception:
        return False
