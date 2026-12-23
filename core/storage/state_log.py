"""The state_log table: the System State Register's change log, for replay."""

import json

from .connection import DB_PATH

# Through the package, not .connection: tests patch storage.connect to keep
# every read and write off the production database.
from core import storage as _db


def insert_state_rows(rows: list, path: str = DB_PATH):
    """Append a command's state-change rows (see the state_log table)."""
    with _db.connect(path) as conn:
        conn.executemany(
            "INSERT INTO state_log (instance, session_id, seq, op, rel, key, value) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            [(r.get("instance") or "default", str(r["session_id"]), r["seq"],
              r["op"], r.get("rel"), json.dumps(r.get("key")),
              json.dumps(r.get("value"))) for r in rows])


def state_rows(session_id: str, instance: str = "default",
               path: str = DB_PATH) -> list:
    """One session's state-change rows in write order, ready for replay."""
    with _db.connect(path) as conn:
        return [{"seq": r["seq"], "op": r["op"], "rel": r["rel"],
                 "key": json.loads(r["key"]), "value": json.loads(r["value"])}
                for r in conn.execute(
                    "SELECT seq, op, rel, key, value FROM state_log "
                    "WHERE instance=? AND session_id=? ORDER BY id",
                    (instance, str(session_id)))]


def state_rows_of(session_ids: list, instance: str = "default", path: str = DB_PATH,
                  limit: int = 50000) -> list:
    """The state-change rows of several sessions, oldest session first, ready for replay."""
    if not session_ids:
        return []
    marks = ",".join("?" * len(session_ids))
    with _db.connect(path) as conn:
        return [{"seq": r["seq"], "op": r["op"], "rel": r["rel"],
                 "key": json.loads(r["key"]), "value": json.loads(r["value"])}
                for r in conn.execute(
                    f"SELECT seq, op, rel, key, value FROM state_log WHERE instance=? "
                    f"AND session_id IN ({marks}) ORDER BY session_id, id LIMIT ?",
                    (instance, *map(str, session_ids), limit))]
