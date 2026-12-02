# SentinelTrap SQLite Persistence (db.py)
# -------------------------------------------------------------------------
# Phase 7: Database and persistence.
#
# Provides the persistent data layer for events, alerts, and incidents:
#   - init_database()       create/upgrade schema from schema.sql
#   - insert_event()        store a normalised event (idempotent)
#   - insert_alert()        store a deduplicated alert (dedup_key UNIQUE)
#   - insert_incident()     upsert incident, preserving created_at
#   - query helpers         common dashboard queries
#   - link tables           enforced event/alert/incident traceability
#
# Transactions: every write commits atomically; duplicate inserts are
# treated as no-ops (INSERT OR IGNORE) so repeated pipeline runs are
# safe.
# -------------------------------------------------------------------------

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
SCHEMA_FILE = BASE_DIR / "database" / "schema.sql"

DEFAULT_DB_FILE = BASE_DIR / "database" / "sentineltrap.db"


# =====================================================
# CONNECTION MANAGEMENT
# =====================================================

@contextmanager
def get_connection(db_file=None):
    """
    Open a SQLite connection with foreign keys enforced and rows
    returned as dictionaries. Commits on success, rolls back on
    error, and always closes the connection.
    """
    db_file = db_file or DEFAULT_DB_FILE

    connection = sqlite3.connect(str(db_file))
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


# =====================================================
# INITIALISATION AND MIGRATION
# =====================================================

def init_database(db_file=None):
    """
    Create the schema if it does not exist. Safe to call on every
    startup (CREATE TABLE IF NOT EXISTS). Data survives restarts.
    """
    db_file = db_file or DEFAULT_DB_FILE
    db_file = Path(db_file)
    db_file.parent.mkdir(parents=True, exist_ok=True)

    schema_sql = SCHEMA_FILE.read_text(encoding="utf-8")

    with get_connection(db_file) as connection:
        connection.executescript(schema_sql)

    print(f"[+] Database ready: {db_file}")
    return db_file


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


# =====================================================
# EVENT OPERATIONS
# =====================================================

def insert_event(event, service=None, db_file=None):
    """
    Insert a normalised event. Returns True when a new row was
    stored, False when the event_id already exists (duplicate).
    """
    db_file = db_file or DEFAULT_DB_FILE

    event_id = (
        event.get("event_id")
        or event.get("_event_id")
    )

    if not event_id:
        raise ValueError("Event is missing event_id/_event_id")

    timestamp = event.get("timestamp")
    if not timestamp:
        raise ValueError("Event is missing timestamp")

    event_type = event.get("event_type", "unknown")
    source_ip = event.get("source_ip", "unknown")
    username = event.get("username")

    if service is None:
        service = "http" if str(event_type).startswith("http_") else "ssh"

    with get_connection(db_file) as connection:
        cursor = connection.execute(
            """
            INSERT OR IGNORE INTO events
                (event_id, event_type, service, source_ip,
                 username, timestamp, created_at, payload)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                event_type,
                service,
                source_ip,
                username,
                timestamp,
                _now_iso(),
                json.dumps(event),
            ),
        )

        return cursor.rowcount > 0


def get_event(event_id, db_file=None):
    db_file = db_file or DEFAULT_DB_FILE

    with get_connection(db_file) as connection:
        row = connection.execute(
            "SELECT payload FROM events WHERE event_id = ?",
            (event_id,),
        ).fetchone()

    return json.loads(row["payload"]) if row else None


def query_events(
    service=None,
    limit=100,
    offset=0,
    db_file=None,
):
    """Recent events, optionally filtered by service."""
    db_file = db_file or DEFAULT_DB_FILE

    sql = "SELECT payload FROM events"
    params = []

    if service:
        sql += " WHERE service = ?"
        params.append(service)

    sql += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    with get_connection(db_file) as connection:
        rows = connection.execute(sql, params).fetchall()

    return [json.loads(row["payload"]) for row in rows]


# =====================================================
# ALERT OPERATIONS
# =====================================================

def insert_alert(alert, db_file=None):
    """
    Insert an alert. Deduplication is enforced by the UNIQUE
    dedup_key column: repeated detector runs are no-ops.

    Returns True when a new row was stored, False on duplicate.
    Source-event links are recorded in alert_events.
    """
    db_file = db_file or DEFAULT_DB_FILE

    alert_id = alert.get("alert_id")
    if not alert_id:
        raise ValueError("Alert is missing alert_id")

    with get_connection(db_file) as connection:
        cursor = connection.execute(
            """
            INSERT OR IGNORE INTO alerts
                (alert_id, dedup_key, rule_id, alert_type, severity,
                 detection_key, attempt_count, first_attempt,
                 last_attempt, timestamp, created_at, payload)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                alert.get("dedup_key") or alert_id,
                alert.get("rule_id", "unknown"),
                alert.get("alert_type", "unknown"),
                alert.get("severity", "low"),
                alert.get("detection_key"),
                alert.get("attempt_count", 0),
                alert.get("first_attempt"),
                alert.get("last_attempt"),
                alert.get("timestamp") or _now_iso(),
                _now_iso(),
                json.dumps(alert),
            ),
        )

        stored = cursor.rowcount > 0

        if stored:
            _link_events(
                connection,
                "alert_events",
                "alert_id",
                alert_id,
                alert.get("source_event_ids", []),
            )

        return stored


def _link_events(connection, table, link_column, owner_id, event_ids):
    """Record traceability links, ignoring unknown event IDs."""
    for event_id in event_ids or []:
        connection.execute(
            f"INSERT OR IGNORE INTO {table} "
            f"({link_column}, event_id) VALUES (?, ?)",
            (owner_id, event_id),
        )


def get_alert(alert_id, db_file=None):
    db_file = db_file or DEFAULT_DB_FILE

    with get_connection(db_file) as connection:
        row = connection.execute(
            "SELECT payload FROM alerts WHERE alert_id = ?",
            (alert_id,),
        ).fetchone()

    return json.loads(row["payload"]) if row else None


def query_alerts(
    rule_id=None,
    severity=None,
    limit=100,
    db_file=None,
):
    """Recent alerts, optionally filtered by rule and severity."""
    db_file = db_file or DEFAULT_DB_FILE

    sql = "SELECT payload FROM alerts"
    conditions = []
    params = []

    if rule_id:
        conditions.append("rule_id = ?")
        params.append(rule_id)

    if severity:
        conditions.append("severity = ?")
        params.append(severity)

    if conditions:
        sql += " WHERE " + " AND ".join(conditions)

    sql += " ORDER BY first_attempt DESC LIMIT ?"
    params.append(limit)

    with get_connection(db_file) as connection:
        rows = connection.execute(sql, params).fetchall()

    return [json.loads(row["payload"]) for row in rows]


# =====================================================
# INCIDENT OPERATIONS
# =====================================================

def insert_incident(incident, db_file=None):
    """
    Upsert an incident.

    - New incident: insert with created_at set now.
    - Existing incident: preserve created_at and updated_at when
      content is unchanged; bump updated_at when it changed.
      The incident identity (incident_id) is never altered.

    Returns "created", "updated", or "unchanged".
    """
    db_file = db_file or DEFAULT_DB_FILE

    incident_id = incident.get("incident_id")
    if not incident_id:
        raise ValueError("Incident is missing incident_id")

    now = _now_iso()

    with get_connection(db_file) as connection:
        existing = connection.execute(
            "SELECT payload, created_at FROM incidents "
            "WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()

        if existing is None:
            record = dict(incident)
            record["created_at"] = incident.get("created_at") or now
            record["updated_at"] = None

            connection.execute(
                """
                INSERT INTO incidents
                    (incident_id, incident_type, severity, alert_count,
                     first_attempt, last_attempt, timestamp,
                     created_at, updated_at, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    incident.get("incident_type", "single_detection"),
                    incident.get("severity", "low"),
                    incident.get("alert_count", 0),
                    incident.get("first_attempt"),
                    incident.get("last_attempt"),
                    incident.get("timestamp") or now,
                    record["created_at"],
                    None,
                    json.dumps(record),
                ),
            )

            _link_events(
                connection,
                "incident_events",
                "incident_id",
                incident_id,
                incident.get("source_event_ids", []),
            )

            _link_alerts(
                connection,
                incident_id,
                incident.get("alert_ids", []),
            )

            return "created"

        # Existing incident: compare content without update metadata
        # or stored created_at, which only the database owns.
        old_payload = json.loads(existing["payload"])
        new_payload = dict(incident)
        new_payload.pop("updated_at", None)
        new_payload.pop("created_at", None)
        old_payload.pop("updated_at", None)
        old_payload.pop("created_at", None)

        if new_payload == old_payload:
            return "unchanged"

        updated = dict(incident)
        updated["created_at"] = (
            existing["created_at"] or incident.get("timestamp")
        )
        updated["updated_at"] = now

        connection.execute(
            """
            UPDATE incidents
            SET incident_type = ?, severity = ?, alert_count = ?,
                first_attempt = ?, last_attempt = ?, timestamp = ?,
                updated_at = ?, payload = ?
            WHERE incident_id = ?
            """,
            (
                incident.get("incident_type", "single_detection"),
                incident.get("severity", "low"),
                incident.get("alert_count", 0),
                incident.get("first_attempt"),
                incident.get("last_attempt"),
                incident.get("timestamp") or now,
                now,
                json.dumps(updated),
                incident_id,
            ),
        )

        _link_events(
            connection,
            "incident_events",
            "incident_id",
            incident_id,
            incident.get("source_event_ids", []),
        )

        _link_alerts(
            connection,
            incident_id,
            incident.get("alert_ids", []),
        )

        return "updated"


def _link_alerts(connection, incident_id, alert_ids):
    for alert_id in alert_ids or []:
        connection.execute(
            "INSERT OR IGNORE INTO incident_alerts "
            "(incident_id, alert_id) VALUES (?, ?)",
            (incident_id, alert_id),
        )


def get_incident(incident_id, db_file=None):
    db_file = db_file or DEFAULT_DB_FILE

    with get_connection(db_file) as connection:
        row = connection.execute(
            "SELECT payload FROM incidents WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()

    return json.loads(row["payload"]) if row else None


def query_incidents(
    severity=None,
    limit=100,
    db_file=None,
):
    """Recent incidents, optionally filtered by severity."""
    db_file = db_file or DEFAULT_DB_FILE

    sql = "SELECT payload FROM incidents"
    params = []

    if severity:
        sql += " WHERE severity = ?"
        params.append(severity)

    sql += " ORDER BY first_attempt DESC LIMIT ?"
    params.append(limit)

    with get_connection(db_file) as connection:
        rows = connection.execute(sql, params).fetchall()

    return [json.loads(row["payload"]) for row in rows]


# =====================================================
# DASHBOARD SUMMARY QUERIES
# =====================================================

def summary_counts(db_file=None):
    """Aggregate counts for the dashboard overview view."""
    db_file = db_file or DEFAULT_DB_FILE

    with get_connection(db_file) as connection:
        counts = {}

        for table in ("events", "alerts", "incidents"):
            row = connection.execute(
                f"SELECT COUNT(*) AS total FROM {table}"
            ).fetchone()
            counts[table] = row["total"]

        row = connection.execute(
            "SELECT service, COUNT(*) AS total FROM events "
            "GROUP BY service"
        ).fetchall()
        counts["events_by_service"] = {
            r["service"]: r["total"] for r in row
        }

        return counts


# =====================================================
# ENRICHMENT OPERATIONS (Phase 8)
# =====================================================

def store_enrichment(ip, source, looked_up_at, payload, db_file=None):
    """
    Store or replace an enrichment record for an IP.

    Returns True when a new row was stored, False when the IP
    already had a record (it is replaced via upsert semantics).
    Silently no-ops when the enrichment table does not exist yet
    (e.g. before init_database has been called on the target db).
    """
    db_file = db_file or DEFAULT_DB_FILE

    try:
        with get_connection(db_file) as connection:
            connection.execute(
                """
                INSERT INTO enrichment (ip, source, looked_up_at, payload)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    source = excluded.source,
                    looked_up_at = excluded.looked_up_at,
                    payload = excluded.payload
                """,
                (
                    ip,
                    source,
                    looked_up_at,
                    json.dumps(payload),
                ),
            )
    except sqlite3.OperationalError:
        return False

    return True


def load_enrichment(ip, db_file=None):
    """
    Load a cached enrichment record for an IP.

    Returns a dict with ip, source, looked_up_at and the provider
    data under "data", or None when nothing is cached or the table
    does not exist yet (e.g. before init_database has been called).
    """
    db_file = db_file or DEFAULT_DB_FILE

    try:
        with get_connection(db_file) as connection:
            row = connection.execute(
                "SELECT ip, source, looked_up_at, payload "
                "FROM enrichment WHERE ip = ?",
                (ip,),
            ).fetchone()
    except sqlite3.OperationalError:
        return None

    if row is None:
        return None

    record = {
        "ip": row["ip"],
        "source": row["source"],
        "looked_up_at": row["looked_up_at"],
        "data": json.loads(row["payload"]),
    }

    return record


def query_enrichment(limit=100, db_file=None):
    """Cached enrichment records for dashboard source-intelligence views."""
    db_file = db_file or DEFAULT_DB_FILE

    with get_connection(db_file) as connection:
        rows = connection.execute(
            "SELECT ip, source, looked_up_at, payload "
            "FROM enrichment ORDER BY looked_up_at DESC LIMIT ?",
            (limit,),
        ).fetchall()

    records = []

    for row in rows:
        records.append({
            "ip": row["ip"],
            "source": row["source"],
            "looked_up_at": row["looked_up_at"],
            "data": json.loads(row["payload"]),
        })

    return records
