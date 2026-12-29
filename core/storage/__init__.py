"""
core/storage — SQLite data layer for session command logs.

Replaces "one JSON file per session, thousands of files per sensor". That
layout had two scaling problems:

  READ  — the dashboard globbed and json.load()ed every file on each cache
          miss (3,811 files / 105 MB today), which blocks for ~300ms and gets
          worse with every new session.
  WRITE — main.py's log() read the whole session file, appended one record,
          and rewrote the whole thing. A 100-command session therefore did 100
          rewrites of a steadily growing file: O(n^2) bytes per session.

Both become a single indexed statement here.

WAL is enabled so the dashboard can read while a sensor is mid-write — that
is what makes near-real-time refresh work without reader/writer blocking.

Rows carry a natural key (instance, session_id, seq) with a UNIQUE index, so
importing the legacy JSON files is idempotent: re-running --migrate can never
double-insert.

    python -m core.storage --migrate      # import existing data/logs/sessions*/ files
    python -m core.storage                # row counts per instance

One module per table or job:

    schema       every table and index
    connection   DB_PATH, connect(), connect_readonly()
    commands     sessions: what attackers typed
    state_log    the state register's change log, for replay
    auth         login attempts
    impactful    high-FI audit log
    alerts       detections and their triage state
    health       heartbeats and counters shared across processes
    traffic      real attacker traffic vs experiment runs
    browse       read-only browsing for the Database page
    retention    prune()
    migrate      legacy JSON imports

Callers use `from core import storage` and `storage.<name>`; every name is
re-exported here. Modules call connect() as `storage.connect` (late lookup),
so patching storage.connect, as tests/conftest.py does, covers every query.
"""

# connection first: every other module reads DB_PATH from it at import time.
from .schema import SCHEMA
from .connection import DB_PATH, connect, init_db, connect_readonly
from .commands import (COLUMNS, SUMMARY_COLUMNS, insert_command, queue_command,
                       flush_commands, prior_sessions,
                       commands_of, query_all, query_all_df, query_range, time_bounds,
                       query_session, query_recent, query_after, max_command_id, stats)
from .state_log import insert_state_rows, state_rows, state_rows_of
from .auth import AUTH_COLUMNS, insert_auth, query_auth, query_auth_range
from .impactful import IMPACTFUL_COLUMNS, insert_impactful, query_impactful, count_impactful
from .alerts import (ALERT_STATES, upsert_alert, set_alert_state, mark_alert_routed,
                     query_alerts, get_alert, alert_counts,
                     query_alert_groups, set_group_state,
                     mark_group_notified, group_notice, groups_with_folded)
from .health import record_health, read_health, bump_counter, counter_total, db_writable
from .traffic import (EXPERIMENT_SRC_PREFIXES, HARNESS_TOKEN_MAXLEN, EXPERIMENT_SRC_EXACT,
                      _is_non_routable, is_experiment_ip, is_experiment_row, real_rows)
from .browse import (MAX_BROWSE_ROWS, list_tables, table_schema, browse_table,
                     run_readonly_query)
from .retention import PRUNE_TABLES, prune
from .migrate import migrate_from_json, migrate_auth_from_json, migrate_impactful_from_json

__all__ = [
    "SCHEMA", "DB_PATH", "connect", "init_db", "connect_readonly",
    "COLUMNS", "SUMMARY_COLUMNS", "insert_command", "queue_command", "flush_commands",
    "prior_sessions", "commands_of",
    "query_all", "query_all_df", "query_range", "time_bounds", "query_session",
    "query_recent", "query_after", "max_command_id", "stats",
    "insert_state_rows", "state_rows", "state_rows_of",
    "AUTH_COLUMNS", "insert_auth", "query_auth", "query_auth_range",
    "IMPACTFUL_COLUMNS", "insert_impactful", "query_impactful", "count_impactful",
    "ALERT_STATES", "upsert_alert", "set_alert_state", "mark_alert_routed",
    "query_alerts", "get_alert", "alert_counts",
    "query_alert_groups", "set_group_state",
    "mark_group_notified", "group_notice", "groups_with_folded",
    "record_health", "read_health", "bump_counter", "counter_total", "db_writable",
    "EXPERIMENT_SRC_PREFIXES", "HARNESS_TOKEN_MAXLEN", "EXPERIMENT_SRC_EXACT",
    "_is_non_routable", "is_experiment_ip", "is_experiment_row", "real_rows",
    "MAX_BROWSE_ROWS", "list_tables", "table_schema", "browse_table", "run_readonly_query",
    "PRUNE_TABLES", "prune",
    "migrate_from_json", "migrate_auth_from_json", "migrate_impactful_from_json",
]
