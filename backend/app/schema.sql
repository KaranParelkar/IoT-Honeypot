-- =============================================================================
-- IoT Honeypot - SQLite schema (WAL)
--
-- One row per normalized decoy event. The collector is the only writer; the API
-- reads through its own connection. WAL lets both work at the same time.
--
-- `id` is sha1(decoy|raw log line): re-reading a rotated or replayed log cannot
-- duplicate an event, which is what makes the collector restart-safe.
-- =============================================================================

CREATE TABLE IF NOT EXISTS events (
    id          TEXT PRIMARY KEY,
    ts          TEXT    NOT NULL,          -- ISO-8601 UTC, as shown in the UI
    ts_epoch    REAL    NOT NULL,          -- sortable / windowed queries
    decoy       TEXT    NOT NULL,
    service     TEXT    NOT NULL,
    proto       TEXT    NOT NULL,
    src_ip      TEXT    NOT NULL,
    src_port    INTEGER NOT NULL DEFAULT 0,
    dst_port    INTEGER NOT NULL DEFAULT 0,
    event_type  TEXT    NOT NULL,
    severity    TEXT    NOT NULL,
    score       INTEGER NOT NULL,
    message     TEXT    NOT NULL,
    country     TEXT    NOT NULL DEFAULT 'Unknown',
    asn         TEXT    NOT NULL DEFAULT 'unresolved',
    username    TEXT,
    password    TEXT,
    command     TEXT,
    session_id  TEXT,
    raw         TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_ts     ON events (ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_events_src    ON events (src_ip, ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_events_decoy  ON events (decoy, ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_events_sev    ON events (severity, ts_epoch DESC);

-- -----------------------------------------------------------------------------
-- Cowrie shell sessions, reconstructed from the JSON log for the Replay page.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT PRIMARY KEY,
    decoy       TEXT NOT NULL,
    src_ip      TEXT NOT NULL,
    start_epoch REAL NOT NULL,
    start_ts    TEXT NOT NULL,
    end_epoch   REAL,
    username    TEXT
);

CREATE TABLE IF NOT EXISTS session_steps (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT    NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    ts         TEXT    NOT NULL,
    ts_epoch   REAL    NOT NULL,
    input      TEXT    NOT NULL,
    output     TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_steps_session ON session_steps (session_id, seq);

-- -----------------------------------------------------------------------------
-- Indicators extracted from captured activity. Hashes and URLs only.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS iocs (
    id         TEXT PRIMARY KEY,
    type       TEXT    NOT NULL,
    value      TEXT    NOT NULL,
    confidence INTEGER NOT NULL,
    source     TEXT    NOT NULL,
    first_seen TEXT    NOT NULL,
    first_epoch REAL   NOT NULL,
    last_seen  TEXT    NOT NULL,
    last_epoch REAL    NOT NULL,
    tags       TEXT    NOT NULL DEFAULT '[]',
    exported   INTEGER NOT NULL DEFAULT 0
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_iocs_value ON iocs (type, value);
CREATE INDEX IF NOT EXISTS idx_iocs_last ON iocs (last_epoch DESC);

-- -----------------------------------------------------------------------------
-- Tail offsets, so a restart does not re-read whole files.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ingest_offsets (
    file       TEXT PRIMARY KEY,
    inode      TEXT,
    offset     INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- -----------------------------------------------------------------------------
-- Detection rule hits. Written by the collector from backend/rules/*.yml, read
-- by the dashboard and the EDR feed. `id` is sha1(rule|event), so a replayed
-- log line cannot create a duplicate detection.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS detections (
    id          TEXT PRIMARY KEY,
    event_id    TEXT    NOT NULL,
    rule_id     TEXT    NOT NULL,
    rule_name   TEXT    NOT NULL,
    description TEXT    NOT NULL DEFAULT '',
    severity    TEXT    NOT NULL,
    score       INTEGER NOT NULL,
    ts          TEXT    NOT NULL,
    ts_epoch    REAL    NOT NULL,
    src_ip      TEXT    NOT NULL,
    decoy       TEXT    NOT NULL,
    service     TEXT    NOT NULL DEFAULT '',
    event_type  TEXT    NOT NULL,
    message     TEXT    NOT NULL DEFAULT '',
    evidence    TEXT    NOT NULL DEFAULT '{}',
    tags        TEXT    NOT NULL DEFAULT '[]',
    mitre       TEXT    NOT NULL DEFAULT '[]',
    response    TEXT    NOT NULL DEFAULT '[]',
    occurrences INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_det_ts     ON detections (ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_det_src    ON detections (src_ip, ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_det_rule   ON detections (rule_id, ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_det_sev    ON detections (severity, ts_epoch DESC);

-- -----------------------------------------------------------------------------
-- Local LLM verdicts, one row per source address (latest wins). Kept separate
-- from events so a slow or missing model can never block ingest.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS analysis (
    src_ip           TEXT PRIMARY KEY,
    created_epoch    REAL    NOT NULL,
    created_ts       TEXT    NOT NULL,
    status           TEXT    NOT NULL DEFAULT 'ok',
    model            TEXT    NOT NULL DEFAULT '',
    verdict          TEXT    NOT NULL DEFAULT 'unknown',
    confidence       INTEGER NOT NULL DEFAULT 0,
    summary          TEXT    NOT NULL DEFAULT '',
    activity         TEXT    NOT NULL DEFAULT '',
    tags             TEXT    NOT NULL DEFAULT '[]',
    mitre            TEXT    NOT NULL DEFAULT '[]',
    action           TEXT    NOT NULL DEFAULT '',
    event_count      INTEGER NOT NULL DEFAULT 0,
    last_event_epoch REAL    NOT NULL DEFAULT 0,
    max_score        INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_analysis_created ON analysis (created_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_analysis_verdict ON analysis (verdict, confidence DESC);
