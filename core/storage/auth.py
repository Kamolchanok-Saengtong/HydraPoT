"""The auth table: login attempts and connection events."""

import sqlite3

from .connection import DB_PATH

# Through the package, not .connection: tests patch storage.connect to keep
# every read and write off the production database.
from core import storage as _db


AUTH_COLUMNS = ("instance", "timestamp", "src_ip", "src_port",
                "username", "password", "auth_type", "event")


def insert_auth(entry: dict, path: str = DB_PATH):
    """Append one login attempt / connection event."""
    with _db.connect(path) as conn:
        row = {**entry, "instance": entry.get("instance") or "default"}
        conn.execute(
            f"INSERT INTO auth ({','.join(AUTH_COLUMNS)}) "
            f"VALUES ({','.join('?' * len(AUTH_COLUMNS))})",
            tuple(row.get(c) for c in AUTH_COLUMNS),
        )


def query_auth(instance: str = None, limit: int = None, path: str = DB_PATH) -> list:
    """Login attempts, oldest first — the order the dashboard feed expects."""
    try:
        with _db.connect(path) as conn:
            if limit:
                # newest N, then flipped back into chronological order
                q = "SELECT * FROM auth{} ORDER BY timestamp DESC LIMIT ?"
                args = ([instance, limit] if instance and instance != "all" else [limit])
                cur = conn.execute(q.format(" WHERE instance=?" if len(args) == 2 else ""), args)
                return [dict(r) for r in cur][::-1]
            if instance and instance != "all":
                cur = conn.execute(
                    "SELECT * FROM auth WHERE instance=? ORDER BY timestamp", (instance,))
            else:
                cur = conn.execute("SELECT * FROM auth ORDER BY timestamp")
            return [dict(r) for r in cur]
    except sqlite3.Error:
        return []


def query_auth_range(start: str, end: str, instance: str = None,
                     path: str = DB_PATH) -> list:
    """Auth events within a time range, oldest first — the auth-table twin of
    query_range(). Separate from query_auth() so its existing callers keep
    their current signature."""
    try:
        with _db.connect(path) as conn:
            if instance and instance != "all":
                cur = conn.execute(
                    "SELECT * FROM auth "
                    "WHERE timestamp >= ? AND timestamp <= ? AND instance = ? "
                    "ORDER BY timestamp", (start, end, instance))
            else:
                cur = conn.execute(
                    "SELECT * FROM auth WHERE timestamp >= ? AND timestamp <= ? "
                    "ORDER BY timestamp", (start, end))
            return [dict(r) for r in cur]
    except sqlite3.Error:
        return []
