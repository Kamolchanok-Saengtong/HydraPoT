"""The impactful table: the audit log of high-FI commands."""

import sqlite3

from .connection import DB_PATH

# Through the package, not .connection: tests patch storage.connect to keep
# every read and write off the production database.
from core import storage as _db


IMPACTFUL_COLUMNS = ("instance", "session_id", "timestamp", "datetime", "command",
                     "output", "agent", "fi", "fi_label", "score_method")


def insert_impactful(entry: dict, path: str = DB_PATH):
    """Append one impactful (FI >= threshold) event.

    INSERT OR IGNORE against the natural key so a retry can't double-record.
    Note this is an audit log only: the H_i the model actually sees comes from
    MemoryPruner's in-memory buffer, never from here."""
    with _db.connect(path) as conn:
        row = {**entry, "instance": entry.get("instance") or "default"}
        conn.execute(
            f"INSERT OR IGNORE INTO impactful ({','.join(IMPACTFUL_COLUMNS)}) "
            f"VALUES ({','.join('?' * len(IMPACTFUL_COLUMNS))})",
            tuple(row.get(c) for c in IMPACTFUL_COLUMNS),
        )


def query_impactful(session_id: str = None, instance: str = None,
                    path: str = DB_PATH) -> list:
    """Impactful events, oldest first; optionally for one session."""
    try:
        with _db.connect(path) as conn:
            where, args = [], []
            if session_id:
                where.append("session_id=?"); args.append(str(session_id))
            if instance and instance != "all":
                where.append("instance=?"); args.append(instance)
            q = "SELECT * FROM impactful"
            if where:
                q += " WHERE " + " AND ".join(where)
            return [dict(r) for r in conn.execute(q + " ORDER BY timestamp", args)]
    except sqlite3.Error:
        return []


def count_impactful(session_id: str = None, path: str = DB_PATH) -> int:
    """Row count — what FILogManager's summary used to get by re-reading a file."""
    try:
        with _db.connect(path) as conn:
            if session_id:
                return conn.execute(
                    "SELECT COUNT(*) FROM impactful WHERE session_id=?",
                    (str(session_id),)).fetchone()[0]
            return conn.execute("SELECT COUNT(*) FROM impactful").fetchone()[0]
    except sqlite3.Error:
        return 0
