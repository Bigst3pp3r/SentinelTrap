-- SentinelTrap SQLite schema (schema.sql)
-- -------------------------------------------------------------------------
-- Phase 7: Database and persistence.
--
-- Tables:
--   events      raw SSH + HTTP events (one row per captured event)
--   alerts      deduplicated detection alerts
--   incidents   correlated incident records
--   enrichment  IP intelligence results (Phase 8, reserved)
--
-- Referential integrity:
--   alerts.source_event_ids and incidents.source_event_ids are JSON
--   arrays of event IDs; event_ids join table provides enforced
--   traceability from alerts and incidents back to raw events.
--
-- All timestamps are ISO 8601 strings in UTC, matching the JSONL
-- records so a migration from logs is a straight copy.
-- -------------------------------------------------------------------------

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS events (
    event_id     TEXT PRIMARY KEY,
    event_type   TEXT NOT NULL,
    service      TEXT NOT NULL DEFAULT 'ssh',
    source_ip    TEXT NOT NULL DEFAULT 'unknown',
    username     TEXT,
    timestamp    TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    payload      TEXT NOT NULL   -- full normalised event as JSON
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp);
CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events (source_ip);
CREATE INDEX IF NOT EXISTS idx_events_type ON events (event_type);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id       TEXT PRIMARY KEY,
    dedup_key      TEXT NOT NULL UNIQUE,
    rule_id        TEXT NOT NULL,
    alert_type     TEXT NOT NULL,
    severity       TEXT NOT NULL,
    detection_key  TEXT,
    attempt_count  INTEGER NOT NULL,
    first_attempt  TEXT NOT NULL,
    last_attempt   TEXT NOT NULL,
    timestamp      TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    payload        TEXT NOT NULL   -- full alert as JSON
);

CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts (rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_first_attempt ON alerts (first_attempt);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id    TEXT PRIMARY KEY,
    incident_type  TEXT NOT NULL,
    severity       TEXT NOT NULL,
    alert_count    INTEGER NOT NULL,
    first_attempt  TEXT NOT NULL,
    last_attempt   TEXT NOT NULL,
    timestamp      TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    updated_at     TEXT,
    payload        TEXT NOT NULL   -- full incident as JSON
);

CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents (severity);
CREATE INDEX IF NOT EXISTS idx_incidents_first_attempt ON incidents (first_attempt);

-- Traceability: which raw events back an alert. event_id is a soft
-- reference: alerts may cite source events that were never persisted
-- (e.g. legacy JSONL-only events), so no FK is placed on event_id.
CREATE TABLE IF NOT EXISTS alert_events (
    alert_id  TEXT NOT NULL REFERENCES alerts (alert_id) ON DELETE CASCADE,
    event_id  TEXT NOT NULL,
    PRIMARY KEY (alert_id, event_id)
);

-- Traceability: which raw events back an incident (soft event reference).
CREATE TABLE IF NOT EXISTS incident_events (
    incident_id TEXT NOT NULL REFERENCES incidents (incident_id) ON DELETE CASCADE,
    event_id    TEXT NOT NULL,
    PRIMARY KEY (incident_id, event_id)
);

-- Which alerts belong to which incident. alert_id is a soft
-- reference for the same reason as the event links: incidents may
-- cite alerts that were reconstructed from JSONL history rather than
-- stored in the database.
CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id TEXT NOT NULL REFERENCES incidents (incident_id) ON DELETE CASCADE,
    alert_id    TEXT NOT NULL,
    PRIMARY KEY (incident_id, alert_id)
);

-- Phase 8 (IP enrichment) — reserved.
CREATE TABLE IF NOT EXISTS enrichment (
    ip           TEXT PRIMARY KEY,
    source       TEXT NOT NULL,
    looked_up_at TEXT NOT NULL,
    payload      TEXT NOT NULL
);
