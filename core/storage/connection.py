"""Opening the database: the path, WAL connections, and the read-only connection."""

import os
import sqlite3

from .schema import ADDED_COLUMNS, AFTER_COLUMNS, BACKFILL, SCHEMA


# Repo root, two levels up from core/storage/ -- the wrong value starts a
# second, empty database.
_HERE = os.path.abspath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", ".."))
DB_PATH = os.path.join(_HERE, "data", "logs", "hydrapot.db")


_initialised = set()


class _ClosingConnection(sqlite3.Connection):
    """`with connect() as conn:` commits or rolls back, then CLOSES.

    sqlite3's own context manager only commits. The connection was left for
    the garbage collector, and on Python 3.14 that is the cyclic collector,
    not the moment the block ends: a million-row load test piled up 5,114 open
    connections (two file handles each) until the dashboard could not accept
    a socket. Every `with connect(...)` in this module now releases its handles
    when the block ends. (hydrasentinel/auth.py's _store() does the same.)
    """

    def __exit__(self, exc_type, exc, tb):
        try:
            return super().__exit__(exc_type, exc, tb)
        finally:
            self.close()


def connect(path: str = DB_PATH) -> sqlite3.Connection:
    """A WAL-mode connection. Fresh per call: sqlite3 connections are not
    shareable across threads, and the dashboard serves requests threaded.

    The schema is applied once per process per path — running executescript()
    on every read cost more than the queries themselves."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path, timeout=10, factory=_ClosingConnection)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")   # WAL-safe, much faster commits
    if path not in _initialised:
        conn.executescript(SCHEMA)
        _add_columns(conn)
        _initialised.add(path)
    return conn


def _add_columns(conn) -> None:
    for table, column, kind in ADDED_COLUMNS:
        have = {r["name"] for r in conn.execute(f'PRAGMA table_info("{table}")')}
        if column not in have:
            try:
                conn.execute(f'ALTER TABLE "{table}" ADD COLUMN "{column}" {kind}')
                if (table, column) in BACKFILL:
                    conn.execute(BACKFILL[(table, column)])
            except sqlite3.OperationalError as e:
                # Another process added it between the PRAGMA and the ALTER.
                if "duplicate column" not in str(e):
                    raise
    conn.executescript(AFTER_COLUMNS)


def init_db(path: str = DB_PATH):
    # Through the package so a patched storage.connect (tests) is used here too.
    from core import storage as _db
    with _db.connect(path) as conn:
        conn.executescript(SCHEMA)
        _add_columns(conn)


def _deny_attach(action, arg1, arg2, db_name, trigger):
    """Authorizer: refuse ATTACH/DETACH, allow everything else.

    mode=ro protects THIS database, but it does not stop ATTACH — a read-only
    connection can still attach any other SQLite file the process can read and
    select out of it. Verified: without this, `ATTACH DATABASE '/tmp/x.db'`
    succeeded. So the file-access hole is closed here, and the write hole by
    mode=ro; neither alone is sufficient."""
    if action in (sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH):
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def connect_readonly(path: str = DB_PATH) -> sqlite3.Connection:
    """A connection that cannot write and cannot reach other files. Raises if
    the DB doesn't exist yet (mode=ro will not create one, which is what we
    want)."""
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10, factory=_ClosingConnection)
    conn.row_factory = sqlite3.Row
    conn.set_authorizer(_deny_attach)
    return conn


def _now_iso() -> str:
    from datetime import datetime
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
