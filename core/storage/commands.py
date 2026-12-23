"""The sessions table: one row per command an attacker typed."""

import atexit
import queue
import sqlite3
import threading
import time

from .connection import DB_PATH

# Through the package, not .connection: tests patch storage.connect to keep
# every read and write off the production database.
from core import storage as _db


# Column order used by insert_command(); kept in one place so the writer and
# the migration can't drift apart.
COLUMNS = (
    "instance", "session_id", "seq", "timestamp", "src_ip", "public_ip",
    "agent", "cmd", "response", "fi_score", "latency_ms",
    "technique_id", "technique", "tactic",
)


def insert_command(entry: dict, path: str = DB_PATH):
    """Append one command. `seq` is derived from what's already stored for the
    session, so callers don't have to track a counter."""
    with _db.connect(path) as conn:
        inst = entry.get("instance") or "default"
        sid = str(entry.get("session_id"))
        seq = conn.execute(
            "SELECT COALESCE(MAX(seq), -1) + 1 FROM sessions WHERE instance=? AND session_id=?",
            (inst, sid),
        ).fetchone()[0]
        row = {**entry, "instance": inst, "session_id": sid, "seq": seq}
        conn.execute(
            f"INSERT OR IGNORE INTO sessions ({','.join(COLUMNS)}) "
            f"VALUES ({','.join('?' * len(COLUMNS))})",
            tuple(row.get(c) for c in COLUMNS),
        )


class _CommandQueue:
    """One writer thread per process: rows typed in many sessions at once go to
    SQLite in one transaction, instead of one connection and commit per command.

    A busy bot sent commands faster than per-row commits could store them. The
    dashboard still sees a command within FLUSH_S, and atexit writes what is left.
    """
    FLUSH_S = 0.05            # longest a row waits before it is written
    MAX_BATCH = 1000

    def __init__(self):
        self._q = queue.Queue()
        self._thread = None
        self._lock = threading.Lock()
        self._seq = {}         # (path, instance, session) -> next seq, read once per session

    def put(self, row: dict, path: str):
        if self._thread is None:
            with self._lock:
                if self._thread is None:
                    self._thread = threading.Thread(target=self._run, name="command-writer",
                                                    daemon=True)
                    self._thread.start()
        self._q.put((path, row))

    def flush(self, timeout: float = 10.0) -> bool:
        """Wait until every queued row is written. False if it took longer."""
        end = time.monotonic() + timeout
        while self._q.unfinished_tasks and time.monotonic() < end:
            time.sleep(0.01)
        return not self._q.unfinished_tasks

    def _run(self):
        while True:
            batch = [self._q.get()]
            end = time.monotonic() + self.FLUSH_S
            while len(batch) < self.MAX_BATCH:
                try:
                    batch.append(self._q.get(timeout=max(0.0, end - time.monotonic())))
                except queue.Empty:
                    break
            try:
                by_path = {}
                for path, row in batch:
                    by_path.setdefault(path, []).append(row)
                for path, rows in by_path.items():
                    self._write(path, rows)
            finally:
                for _ in batch:
                    self._q.task_done()

    def _write(self, path, rows):
        for attempt in (1, 2):
            try:
                with _db.connect(path) as conn:
                    values = [tuple(self._numbered(conn, path, r).get(c) for c in COLUMNS)
                              for r in rows]
                    conn.executemany(
                        f"INSERT OR IGNORE INTO sessions ({','.join(COLUMNS)}) "
                        f"VALUES ({','.join('?' * len(COLUMNS))})", values)
                return
            except Exception as e:
                # almost always a writer lock held by another sensor on the same file
                for r in rows:
                    self._seq.pop((path, r.get("instance") or "default", str(r.get("session_id"))), None)
                if attempt == 2:
                    print(f"[storage] LOST {len(rows)} command(s): {type(e).__name__}: {e}")
                else:
                    time.sleep(0.2)

    def _numbered(self, conn, path, entry):
        inst = entry.get("instance") or "default"
        sid = str(entry.get("session_id"))
        key = (path, inst, sid)
        if key not in self._seq:
            if len(self._seq) > 50_000:
                self._seq.clear()               # ended sessions; a live one re-reads its MAX
            self._seq[key] = conn.execute(
                "SELECT COALESCE(MAX(seq), -1) + 1 FROM sessions WHERE instance=? AND session_id=?",
                (inst, sid)).fetchone()[0]
        seq = self._seq[key]
        self._seq[key] = seq + 1
        return {**entry, "instance": inst, "session_id": sid, "seq": seq}


_queue = _CommandQueue()
atexit.register(_queue.flush)


def queue_command(entry: dict, path: str = DB_PATH):
    """insert_command() without waiting: written within _CommandQueue.FLUSH_S."""
    _queue.put(entry, path)


def flush_commands(timeout: float = 10.0) -> bool:
    """Write every queued command now (shutdown, tests). False on timeout."""
    return _queue.flush(timeout)


def prior_sessions(src_ip: str, instance: str = "default", exclude: str = "", days: int = 30,
                   limit: int = 200, after: str = "", path: str = DB_PATH) -> list:
    """This address's earlier sessions, oldest first: [{session_id, first, last, commands}].

    Keyed by source address and nothing else, so one attacker's files are never another's."""
    try:
        with _db.connect(path) as conn:
            return [dict(r) for r in conn.execute(
                "SELECT session_id, MIN(timestamp) AS first, MAX(timestamp) AS last, COUNT(*) AS commands "
                "FROM sessions WHERE instance=? AND src_ip=? AND session_id != ? "
                "AND timestamp >= datetime('now', 'localtime', ?) AND timestamp >= ? GROUP BY session_id "
                "ORDER BY MIN(timestamp) DESC LIMIT ?",
                (instance, src_ip, str(exclude), f"-{int(days)} days", after or "", limit))][::-1]
    except sqlite3.Error:
        return []


def commands_of(session_ids: list, instance: str = "default", path: str = DB_PATH) -> list:
    """What was typed in these sessions, in order."""
    if not session_ids:
        return []
    marks = ",".join("?" * len(session_ids))
    with _db.connect(path) as conn:
        return [r["cmd"] for r in conn.execute(
            f"SELECT cmd FROM sessions WHERE instance=? AND session_id IN ({marks}) "
            "ORDER BY session_id, seq", (instance, *map(str, session_ids)))]


def query_all(path: str = DB_PATH, columns: tuple = None) -> list:
    """Every command, oldest first. Used for full-dataset scans.

    `columns` lets a caller that doesn't need `response` (51.8 MB of a 92 MB
    table, see SUMMARY_COLUMNS below) skip it — same reasoning, applied to
    callers that need SELECT * elsewhere, e.g. aggregator.py's per-session /
    per-time-window scans, which read `technique_id`/`tactic` too so
    SUMMARY_COLUMNS alone isn't enough for them."""
    cols = ",".join(columns) if columns else "*"
    try:
        with _db.connect(path) as conn:
            return [dict(r) for r in conn.execute(
                f"SELECT {cols} FROM sessions ORDER BY timestamp")]
    except sqlite3.Error:
        return []


# Everything except `response`. That one column is 51.8 MB of a 92 MB table and
# no page render reads it — only the IOC extractor does, and only when the
# "Generate Intelligence" button is pressed. Excluding it here is most of the
# difference between a 460ms load and a 145ms one.
SUMMARY_COLUMNS = (
    "instance", "session_id", "seq", "timestamp", "src_ip", "public_ip",
    "agent", "cmd", "fi_score", "latency_ms",
)


def query_all_df(path: str = DB_PATH, include_response: bool = False, strict: bool = False):
    """Every command as a DataFrame. Reads straight from the cursor instead of
    materialising 132k dicts first.

    include_response=False by default: see SUMMARY_COLUMNS for why.
    strict=True raises on a failed read instead of returning an empty frame, so
    a cache can tell "no data" from "could not read" (a locked database)."""
    import pandas as pd
    cols = COLUMNS if include_response else SUMMARY_COLUMNS
    try:
        # Built from plain tuples rather than pd.read_sql_query: same result,
        # ~65ms cheaper at 132k rows because it skips read_sql's per-row
        # adaptation. row_factory is off for the same reason. Read-only, and
        # through connect_readonly so a redirected DB_PATH (tests) is honoured.
        conn = _db.connect_readonly(path)
        conn.row_factory = None
        try:
            rows = conn.execute(
                f"SELECT {','.join(cols)} FROM sessions ORDER BY timestamp").fetchall()
        finally:
            conn.close()
        return pd.DataFrame(rows, columns=list(cols))
    except Exception:
        if strict:
            raise
        return pd.DataFrame()


def query_range(start: str, end: str, instance: str = None,
                columns: tuple = None, path: str = DB_PATH) -> list:
    """Commands with `start` <= timestamp <= `end`, oldest first.

    `start`/`end` are "YYYY-MM-DD HH:MM:SS" strings — the same format the
    writer stores, so this is a plain indexed string comparison (see
    ix_sessions_timestamp / ix_sessions_inst_ts) rather than a per-row date
    parse. Windowed views must use this instead of filtering query_all() in
    Python: a 15-minute window otherwise pays the cost of loading every row
    in the database to throw almost all of them away.

    `columns` behaves as in query_all()."""
    cols = ",".join(columns) if columns else "*"
    try:
        with _db.connect(path) as conn:
            if instance and instance != "all":
                cur = conn.execute(
                    f"SELECT {cols} FROM sessions "
                    "WHERE timestamp >= ? AND timestamp <= ? AND instance = ? "
                    "ORDER BY timestamp", (start, end, instance))
            else:
                cur = conn.execute(
                    f"SELECT {cols} FROM sessions "
                    "WHERE timestamp >= ? AND timestamp <= ? "
                    "ORDER BY timestamp", (start, end))
            return [dict(r) for r in cur]
    except sqlite3.Error:
        return []


def time_bounds(instance: str = None, path: str = DB_PATH) -> tuple:
    """(earliest, latest) timestamp across sessions AND auth, or (None, None).

    Used to default an overview's reference time to the newest event that
    actually exists rather than to `now` — this database spans 2019 to today,
    so anchoring presets on the wall clock renders an empty page on any
    historical capture."""
    lo = hi = None
    try:
        with _db.connect(path) as conn:
            for table in ("sessions", "auth"):
                q = f"SELECT MIN(timestamp), MAX(timestamp) FROM {table}"
                args = ()
                if instance and instance != "all":
                    q += " WHERE instance = ?"
                    args = (instance,)
                a, b = conn.execute(q, args).fetchone()
                if a and (lo is None or a < lo):
                    lo = a
                if b and (hi is None or b > hi):
                    hi = b
    except sqlite3.Error:
        return (None, None)
    return (lo, hi)


def query_session(session_id: str, instance: str = None, path: str = DB_PATH) -> list:
    """One session's commands in order, `response` included — the drill-down
    case, where fetching the big column is fine because it's one session."""
    try:
        with _db.connect(path) as conn:
            if instance:
                cur = conn.execute(
                    "SELECT * FROM sessions WHERE session_id=? AND instance=? ORDER BY seq",
                    (str(session_id), instance))
            else:
                cur = conn.execute(
                    "SELECT * FROM sessions WHERE session_id=? ORDER BY seq",
                    (str(session_id),))
            return [dict(r) for r in cur]
    except sqlite3.Error:
        return []


def query_recent(limit: int = 30, instance: str = None, path: str = DB_PATH) -> list:
    """Newest `limit` commands — the live feed's whole job. Uses the timestamp
    index instead of opening files."""
    try:
        with _db.connect(path) as conn:
            if instance and instance != "all":
                cur = conn.execute(
                    "SELECT * FROM sessions WHERE instance=? ORDER BY timestamp DESC LIMIT ?",
                    (instance, limit))
            else:
                cur = conn.execute(
                    "SELECT * FROM sessions ORDER BY timestamp DESC LIMIT ?", (limit,))
            return [dict(r) for r in cur]
    except sqlite3.Error:
        return []


def query_after(after_id: int, limit: int = 1000, path: str = DB_PATH) -> list:
    """Commands with id > after_id, oldest first: what the live push has not
    sent yet. By id rather than timestamp, so nothing is skipped when many
    commands share one second."""
    try:
        with _db.connect(path) as conn:
            return [dict(r) for r in conn.execute(
                "SELECT * FROM sessions WHERE id > ? ORDER BY id LIMIT ?", (after_id, limit))]
    except sqlite3.Error:
        return []


def max_command_id(path: str = DB_PATH) -> int:
    try:
        with _db.connect(path) as conn:
            return conn.execute("SELECT COALESCE(MAX(id), 0) FROM sessions").fetchone()[0]
    except sqlite3.Error:
        return 0


def stats(path: str = DB_PATH) -> dict:
    with _db.connect(path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        per = {r["instance"]: r["n"] for r in conn.execute(
            "SELECT instance, COUNT(*) n FROM sessions GROUP BY instance ORDER BY n DESC")}
        sess = conn.execute("SELECT COUNT(DISTINCT session_id) FROM sessions").fetchone()[0]
    return {"rows": total, "sessions": sess, "per_instance": per}
