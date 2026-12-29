"""The database schema: every table and index, applied once per process by connect()."""



SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    instance     TEXT NOT NULL DEFAULT 'default',
    session_id   TEXT NOT NULL,
    seq          INTEGER NOT NULL,
    timestamp    TEXT,
    src_ip       TEXT,
    public_ip    TEXT,
    agent        TEXT,
    cmd          TEXT,
    response     TEXT,
    fi_score     INTEGER,
    latency_ms   REAL,
    technique_id TEXT,
    technique    TEXT,
    tactic       TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_sessions_natural
    ON sessions(instance, session_id, seq);
CREATE INDEX IF NOT EXISTS ix_sessions_timestamp ON sessions(timestamp);
CREATE INDEX IF NOT EXISTS ix_sessions_session   ON sessions(session_id);
CREATE INDEX IF NOT EXISTS ix_sessions_instance  ON sessions(instance);
-- composite, for the live feed's "newest N for ONE sensor". Without it that
-- query filters by instance and then sorts the matches; with it the rows are
-- already in the right order and SQLite just walks back N of them.
CREATE INDEX IF NOT EXISTS ix_sessions_inst_ts   ON sessions(instance, timestamp);

CREATE TABLE IF NOT EXISTS auth (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    instance   TEXT NOT NULL DEFAULT 'default',
    timestamp  TEXT,
    src_ip     TEXT,
    src_port   INTEGER,
    username   TEXT,
    password   TEXT,
    auth_type  TEXT,
    event      TEXT
);
CREATE INDEX IF NOT EXISTS ix_auth_timestamp ON auth(timestamp);
CREATE INDEX IF NOT EXISTS ix_auth_instance  ON auth(instance, timestamp);

CREATE TABLE IF NOT EXISTS impactful (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    instance     TEXT NOT NULL DEFAULT 'default',
    session_id   TEXT,
    timestamp    REAL,      -- epoch float, as FILogManager records it
    datetime     TEXT,      -- ISO string, same instant
    command      TEXT,
    output       TEXT,
    agent        TEXT,
    fi           INTEGER,
    fi_label     TEXT,
    score_method TEXT       -- rule vs LLM; the one field `sessions` lacks
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_impactful_natural
    ON impactful(session_id, timestamp, command);
CREATE INDEX IF NOT EXISTS ix_impactful_session ON impactful(session_id);
CREATE INDEX IF NOT EXISTS ix_impactful_ts      ON impactful(timestamp);
-- Login attempts have no natural key: the same IP can retry the same
-- credentials in the same second, and those really are distinct events. So
-- dedupe for the one-off JSON import is done by the importer, not by a UNIQUE
-- index that would silently discard real repeats at runtime.

-- Alerts: a detection an analyst is expected to ACT on, with state that
-- outlives a page render. Everything upstream is recomputed from scratch on
-- every window load; this table is the one place the pipeline remembers
-- something a human did.
--
-- alert_key is the natural key and must stay stable across recomputation, or
-- acknowledging an alert would be undone by the next refresh. It is
-- rule_id|link_type|link_value, and every part is derived rather than
-- generated: link_value is the sha1 of a command sequence, or "type:value" for
-- an indicator, or the source address -- the same relationship produces the
-- same key tomorrow. An AUTOINCREMENT id would NOT be stable, which is why the
-- unique index is on (instance, alert_key) and writes are upserts.
--
-- The counted fields are a SNAPSHOT for triage, refreshed on each upsert. They
-- are not the source of truth; correlation is, and re-deriving from it is
-- always correct. Analyst state (state/acknowledged_*/note) is the opposite:
-- it exists nowhere else and is never overwritten by a refresh.
CREATE TABLE IF NOT EXISTS alerts (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    instance         TEXT NOT NULL DEFAULT 'default',
    alert_key        TEXT NOT NULL,
    alert_rule       TEXT,      -- which alert rule promoted it
    detection_rule   TEXT,      -- the detection rule that surfaced it
    link_type        TEXT,      -- the correlation strategy
    link_value       TEXT,
    title            TEXT,
    severity         TEXT,      -- NULL = unrated, never coerced to a level
    member_count     INTEGER,
    distinct_sources INTEGER,
    first_seen       TEXT,      -- of the ACTIVITY, from the relationship
    last_seen        TEXT,
    created_at       TEXT,      -- of the ALERT RECORD; a different question
    updated_at       TEXT,
    state            TEXT NOT NULL DEFAULT 'new',   -- new|acknowledged|closed
    acknowledged_by  TEXT,
    acknowledged_at  TEXT,
    closed_at        TEXT,
    note             TEXT,
    routed_at        TEXT,      -- last successful delivery, NULL = never sent
    src_ip           TEXT,      -- the one source behind it; NULL when several
    notified_at      TEXT       -- this alert carried its group's push message
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_alerts_natural ON alerts(instance, alert_key);
CREATE INDEX IF NOT EXISTS ix_alerts_state    ON alerts(state);
CREATE INDEX IF NOT EXISTS ix_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS ix_alerts_updated  ON alerts(updated_at);

-- Runtime facts the API cannot observe for itself. `hp start` (the SSH
-- honeypot and its sweeper) and `hp --dashboard` (uvicorn) are SEPARATE
-- PROCESSES sharing only this file, so a module-global counter in one is
-- invisible to the other. These two tables are that channel.
--
-- A heartbeat, not a status: the writer records when it last ran, and the
-- reader decides whether that is too long ago. A sweeper that died three
-- hours back then reads as stale rather than silently missing.
CREATE TABLE IF NOT EXISTS runtime_health (
    instance   TEXT NOT NULL DEFAULT 'default',
    component  TEXT NOT NULL,
    updated_at TEXT,
    ok         INTEGER,
    detail     TEXT,
    PRIMARY KEY (instance, component)
);

-- Counters for things that happen too often to log one row each, bucketed by
-- hour so "the last hour" is one SELECT and the history is kept for free.
CREATE TABLE IF NOT EXISTS runtime_counters (
    instance TEXT NOT NULL DEFAULT 'default',
    name     TEXT NOT NULL,
    hour     TEXT NOT NULL,          -- 'YYYY-MM-DD HH'
    n        INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (instance, name, hour)
);

-- The System State Register's change log (shell/state/register.py): one row per
-- fact added (+) or removed (-), plus refused changes (!) and the seed. seq
-- matches sessions.seq; -1 is the profile before the first command.
-- Replaying the rows in id order rebuilds the state at any command.
CREATE TABLE IF NOT EXISTS state_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    instance   TEXT NOT NULL DEFAULT 'default',
    session_id TEXT NOT NULL,
    seq        INTEGER NOT NULL,
    op         TEXT NOT NULL,
    rel        TEXT,
    key        TEXT,
    value      TEXT
);
CREATE INDEX IF NOT EXISTS idx_state_log_session
    ON state_log (instance, session_id, seq);
"""


# Columns added after a table first shipped: CREATE TABLE IF NOT EXISTS leaves an
# existing database without them, so connect() adds each one that is missing.
# Indexes on them live here too: they cannot be created before the column exists.
ADDED_COLUMNS = [
    ("alerts", "src_ip", "TEXT"),
    ("alerts", "notified_at", "TEXT"),
]
# Run once, when the column is first added.
BACKFILL = {
    # routed before grouping existed = already announced, one message each;
    # without this the first "still active" update would count them all again
    ("alerts", "notified_at"): "UPDATE alerts SET notified_at = routed_at WHERE routed_at IS NOT NULL",
}
AFTER_COLUMNS = """
-- one attacker's alerts under one rule are read as a group (/alerts/groups)
CREATE INDEX IF NOT EXISTS ix_alerts_group ON alerts(instance, alert_rule, src_ip);
"""
