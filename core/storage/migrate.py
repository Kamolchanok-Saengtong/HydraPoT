"""One-off imports of the legacy JSON logs. Each is idempotent."""

import json
import os
import glob

from .connection import DB_PATH, _HERE
from .commands import COLUMNS
from .auth import AUTH_COLUMNS
from .impactful import IMPACTFUL_COLUMNS

# Through the package, not .connection: tests patch storage.connect to keep
# every read and write off the production database.
from core import storage as _db


def migrate_from_json(session_glob: str = None, path: str = DB_PATH) -> dict:
    """One-off import of the legacy per-session JSON files.

    Idempotent via the (instance, session_id, seq) unique index — running it
    twice inserts nothing the second time. The JSON files are left untouched
    as an archive; the dashboard simply stops reading them."""
    if session_glob is None:
        session_glob = os.path.join(_HERE, "data", "logs", "sessions*", "*.json")

    _db.init_db(path)
    stats = {"files": 0, "rows_seen": 0, "rows_inserted": 0, "unreadable": 0}

    with _db.connect(path) as conn:
        for fp in sorted(glob.glob(session_glob)):
            try:
                with open(fp, encoding="utf-8") as f:
                    rows = json.load(f)
            except Exception:
                stats["unreadable"] += 1
                continue
            if not isinstance(rows, list):
                continue
            stats["files"] += 1

            # seq = position within the file, which is the order the commands
            # were actually run in — the same thing live inserts will produce.
            payload = []
            for seq, r in enumerate(rows):
                stats["rows_seen"] += 1
                row = {**r,
                       "instance": r.get("instance") or "default",
                       "session_id": str(r.get("session_id") or
                                         os.path.basename(fp).replace(".json", "")),
                       "seq": seq}
                payload.append(tuple(row.get(c) for c in COLUMNS))

            before = conn.total_changes
            conn.executemany(
                f"INSERT OR IGNORE INTO sessions ({','.join(COLUMNS)}) "
                f"VALUES ({','.join('?' * len(COLUMNS))})", payload)
            stats["rows_inserted"] += conn.total_changes - before

    return stats


def migrate_auth_from_json(auth_glob: str = None, path: str = DB_PATH) -> dict:
    """One-off import of the legacy auth_log*.json files.

    Idempotent by comparing against what is already stored rather than by a
    UNIQUE index — see the schema comment: genuine duplicate login attempts
    must still be insertable at runtime."""
    if auth_glob is None:
        auth_glob = os.path.join(_HERE, "data", "logs", "auth_log*.json")

    _db.init_db(path)
    stats = {"files": 0, "rows_seen": 0, "rows_inserted": 0}

    with _db.connect(path) as conn:
        seen = {tuple(r) for r in conn.execute(
            f"SELECT {','.join(AUTH_COLUMNS)} FROM auth")}
        for fp in sorted(glob.glob(auth_glob)):
            try:
                with open(fp, encoding="utf-8") as f:
                    rows = json.load(f)
            except Exception:
                continue
            if not isinstance(rows, list):
                continue
            stats["files"] += 1
            for r in rows:
                stats["rows_seen"] += 1
                key = tuple({**r, "instance": r.get("instance") or "default"}.get(c)
                            for c in AUTH_COLUMNS)
                if key in seen:
                    continue
                seen.add(key)
                conn.execute(
                    f"INSERT INTO auth ({','.join(AUTH_COLUMNS)}) "
                    f"VALUES ({','.join('?' * len(AUTH_COLUMNS))})", key)
                stats["rows_inserted"] += 1
    return stats


def migrate_impactful_from_json(imp_glob: str = None, path: str = DB_PATH) -> dict:
    """One-off import of the production impactful logs.

    Deliberately scoped to data/logs/impactful* — the experiment sandbox keeps its own JSON logs
    (experiment_data/results/_direct_fi.json and friends) and must not be touched."""
    if imp_glob is None:
        imp_glob = os.path.join(_HERE, "data", "logs", "impactful*", "*.json")

    _db.init_db(path)
    stats = {"files": 0, "rows_seen": 0, "rows_inserted": 0, "empty": 0}

    with _db.connect(path) as conn:
        for fp in sorted(glob.glob(imp_glob)):
            try:
                with open(fp, encoding="utf-8") as f:
                    rows = json.load(f)
            except Exception:
                continue
            if not isinstance(rows, list):
                continue
            stats["files"] += 1
            if not rows:
                stats["empty"] += 1
                continue
            payload = []
            for r in rows:
                stats["rows_seen"] += 1
                payload.append(tuple({**r, "instance": r.get("instance") or "default"}
                                     .get(c) for c in IMPACTFUL_COLUMNS))
            before = conn.total_changes
            conn.executemany(
                f"INSERT OR IGNORE INTO impactful ({','.join(IMPACTFUL_COLUMNS)}) "
                f"VALUES ({','.join('?' * len(IMPACTFUL_COLUMNS))})", payload)
            stats["rows_inserted"] += conn.total_changes - before
    return stats
