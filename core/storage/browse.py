"""Read-only browsing for the dashboard's Database page."""

import sqlite3

from .connection import DB_PATH

# Through the package, not .connection: tests patch storage.connect to keep
# every read and write off the production database.
from core import storage as _db


# ── Read-only browsing (dashboard "Database" page) ───────────────────────────
#
# Everything below opens the DB through SQLite's own read-only URI mode. That
# is the whole security model: writes are refused by the engine, not by us
# inspecting the SQL. Blocklisting statement keywords is the usual approach and
# it is the wrong one — "SELECT ... " can carry sub-statements, PRAGMA can
# change behaviour, and ATTACH can reach other files. mode=ro makes all of that
# moot: the connection physically cannot modify anything.

MAX_BROWSE_ROWS = 500      # hard cap on rows returned to the browser at once


def list_tables(path: str = DB_PATH) -> list:
    """[{name, rows}] for each real table, biggest first."""
    try:
        with _db.connect_readonly(path) as conn:
            names = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            out = []
            for n in names:
                # table names come from sqlite_master, never from user input,
                # so this f-string can't be injected through
                cnt = conn.execute(f'SELECT COUNT(*) FROM "{n}"').fetchone()[0]
                out.append({"name": n, "rows": cnt})
            return sorted(out, key=lambda t: -t["rows"])
    except sqlite3.Error:
        return []


def table_schema(table: str, path: str = DB_PATH) -> list:
    """[{name, type, pk}] for one table, or [] if it doesn't exist."""
    try:
        with _db.connect_readonly(path) as conn:
            if not _table_exists(conn, table):
                return []
            return [{"name": r["name"], "type": r["type"] or "", "pk": bool(r["pk"])}
                    for r in conn.execute(f'PRAGMA table_info("{table}")')]
    except sqlite3.Error:
        return []


def _table_exists(conn, table: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table,)).fetchone() is not None


def browse_table(table: str, limit: int = 50, offset: int = 0,
                 sort_by: str = None, descending: bool = False,
                 search: str = None, path: str = DB_PATH) -> dict:
    """One page of a table. Returns {columns, rows, total, error}.

    `table` and `sort_by` are validated against the real schema rather than
    interpolated blindly — they can't be parameterised in SQL, so the only safe
    approach is to accept them only if they match something that exists."""
    try:
        with _db.connect_readonly(path) as conn:
            if not _table_exists(conn, table):
                return {"columns": [], "rows": [], "total": 0,
                        "error": f"no such table: {table}"}

            cols = [r["name"] for r in conn.execute(f'PRAGMA table_info("{table}")')]
            where, args = "", []
            if search:
                # match the search across every column, as text
                where = " WHERE " + " OR ".join(
                    f'CAST("{c}" AS TEXT) LIKE ?' for c in cols)
                args = [f"%{search}%"] * len(cols)

            total = conn.execute(
                f'SELECT COUNT(*) FROM "{table}"{where}', args).fetchone()[0]

            order = ""
            if sort_by in cols:                      # ignored unless it's a real column
                order = f' ORDER BY "{sort_by}" ' + ("DESC" if descending else "ASC")

            limit = max(1, min(int(limit), MAX_BROWSE_ROWS))
            rows = [dict(r) for r in conn.execute(
                f'SELECT * FROM "{table}"{where}{order} LIMIT ? OFFSET ?',
                (*args, limit, max(0, int(offset))))]
            return {"columns": cols, "rows": rows, "total": total, "error": None}
    except sqlite3.Error as e:
        return {"columns": [], "rows": [], "total": 0, "error": str(e)}


def run_readonly_query(sql: str, limit: int = MAX_BROWSE_ROWS,
                       path: str = DB_PATH) -> dict:
    """Run an arbitrary query on a read-only connection.

    Any write is rejected by SQLite itself ("attempt to write a readonly
    database"), so this needs no keyword filtering to be safe. The row cap is
    about not shipping 132k rows into the browser, not about security."""
    sql = (sql or "").strip().rstrip(";")
    if not sql:
        return {"columns": [], "rows": [], "error": None, "truncated": False}
    try:
        with _db.connect_readonly(path) as conn:
            cur = conn.execute(sql)
            if cur.description is None:      # e.g. a statement returning nothing
                return {"columns": [], "rows": [], "error": None, "truncated": False}
            cols = [d[0] for d in cur.description]
            rows = [dict(r) for r in cur.fetchmany(limit + 1)]
            truncated = len(rows) > limit
            return {"columns": cols, "rows": rows[:limit],
                    "error": None, "truncated": truncated}
    # sqlite3.Warning (raised for "only one statement at a time") is NOT a
    # subclass of sqlite3.Error, so catching Error alone let it escape as a
    # 500. Any failure here is user-supplied SQL going wrong: report it in the
    # UI, never crash the page.
    except Exception as e:
        return {"columns": [], "rows": [], "error": str(e), "truncated": False}
