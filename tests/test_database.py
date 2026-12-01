# SentinelTrap SQLite Persistence - Test Suite (test_database.py)
# -------------------------------------------------------------------------
# Phase 7 tests: schema creation, persistence across "restarts",
# referential integrity, duplicate handling, and query helpers.
# -------------------------------------------------------------------------

import unittest
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from database import db


def make_event(offset=0, event_id=None, **overrides):
    timestamp = datetime.now(timezone.utc) + timedelta(seconds=offset)

    event = {
        "event_id": event_id or f"event-{offset}",
        "event_type": "authentication_attempt",
        "source_ip": "192.0.2.10",
        "username": "root",
        "timestamp": timestamp.isoformat(),
    }

    event.update(overrides)
    return event


def make_alert(alert_id="alert-001", dedup_key="dk-001", **overrides):
    alert = {
        "alert_id": alert_id,
        "dedup_key": dedup_key,
        "rule_id": "SSH-001",
        "alert_type": "rapid_brute_force",
        "severity": "high",
        "detection_key": "192.0.2.10",
        "attempt_count": 5,
        "first_attempt": "2026-11-19T05:01:51+00:00",
        "last_attempt": "2026-11-19T05:02:10+00:00",
        "timestamp": "2026-11-19T05:02:11+00:00",
        "source_event_ids": ["event-0", "event-1"],
    }

    alert.update(overrides)
    return alert


def make_incident(incident_id="incident-001", **overrides):
    incident = {
        "incident_id": incident_id,
        "incident_type": "single_detection",
        "severity": "high",
        "alert_count": 1,
        "alert_ids": ["alert-001"],
        "detection_rules": ["SSH-001"],
        "source_event_ids": ["event-0", "event-1"],
        "first_attempt": "2026-11-19T05:01:51+00:00",
        "last_attempt": "2026-11-19T05:02:10+00:00",
        "timestamp": "2026-11-19T05:02:11+00:00",
    }

    incident.update(overrides)
    return incident


class DatabaseTestCase(unittest.TestCase):
    """Base class providing a temporary database file."""

    def setUp(self):
        self.temp_dir = TemporaryDirectory()
        self.db_file = Path(self.temp_dir.name) / "test.db"
        db.init_database(self.db_file)
        self.addCleanup(self.temp_dir.cleanup)


class TestSchemaCreation(DatabaseTestCase):

    def test_tables_created(self):
        with db.get_connection(self.db_file) as connection:
            rows = connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()

        names = {row["name"] for row in rows}

        expected = {
            "events", "alerts", "incidents",
            "alert_events", "incident_events", "incident_alerts",
            "enrichment",
        }

        self.assertTrue(expected.issubset(names))

    def test_init_is_idempotent(self):
        # Calling again must not raise or lose data.
        db.insert_event(make_event(), db_file=self.db_file)
        db.init_database(self.db_file)

        self.assertEqual(len(db.query_events(db_file=self.db_file)), 1)


class TestEventPersistence(DatabaseTestCase):

    def test_insert_and_get_event(self):
        event = make_event()

        self.assertTrue(db.insert_event(event, db_file=self.db_file))

        loaded = db.get_event(event["event_id"], db_file=self.db_file)

        self.assertEqual(loaded["username"], "root")
        self.assertEqual(loaded["source_ip"], "192.0.2.10")

    def test_duplicate_event_is_ignored(self):
        event = make_event()

        self.assertTrue(db.insert_event(event, db_file=self.db_file))
        self.assertFalse(db.insert_event(event, db_file=self.db_file))

        self.assertEqual(len(db.query_events(db_file=self.db_file)), 1)

    def test_event_missing_id_raises(self):
        event = make_event()
        event.pop("event_id")

        with self.assertRaises(ValueError):
            db.insert_event(event, db_file=self.db_file)

    def test_service_inferred_from_event_type(self):
        db.insert_event(
            make_event(event_type="http_sqli_probe", event_id="h1"),
            db_file=self.db_file,
        )

        events = db.query_events(service="http", db_file=self.db_file)

        self.assertEqual(len(events), 1)

    def test_data_survives_restart(self):
        event = make_event()
        db.insert_event(event, db_file=self.db_file)

        # Simulate an application restart: new connections to the
        # same file must still see the data.
        loaded = db.get_event(
            event["event_id"],
            db_file=self.db_file,
        )

        self.assertIsNotNone(loaded)


class TestAlertPersistence(DatabaseTestCase):

    def test_insert_and_get_alert(self):
        alert = make_alert()

        self.assertTrue(db.insert_alert(alert, db_file=self.db_file))

        loaded = db.get_alert("alert-001", db_file=self.db_file)

        self.assertEqual(loaded["rule_id"], "SSH-001")

    def test_duplicate_alert_deduplicated_by_key(self):
        self.assertTrue(db.insert_alert(make_alert(), db_file=self.db_file))

        duplicate = make_alert(alert_id="alert-002", dedup_key="dk-001")
        self.assertFalse(db.insert_alert(duplicate, db_file=self.db_file))

        alerts = db.query_alerts(db_file=self.db_file)

        self.assertEqual(len(alerts), 1)

    def test_alert_event_links_recorded(self):
        db.insert_event(make_event(event_id="event-0"), db_file=self.db_file)
        db.insert_event(make_event(event_id="event-1"), db_file=self.db_file)
        db.insert_alert(make_alert(), db_file=self.db_file)

        with db.get_connection(self.db_file) as connection:
            rows = connection.execute(
                "SELECT event_id FROM alert_events WHERE alert_id = ?",
                ("alert-001",),
            ).fetchall()

        self.assertEqual(
            {row["event_id"] for row in rows},
            {"event-0", "event-1"},
        )

    def test_query_alerts_filter_by_rule(self):
        db.insert_alert(make_alert(), db_file=self.db_file)
        db.insert_alert(
            make_alert(
                alert_id="alert-002",
                dedup_key="dk-002",
                rule_id="SSH-002",
            ),
            db_file=self.db_file,
        )

        alerts = db.query_alerts(rule_id="SSH-002", db_file=self.db_file)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "SSH-002")


class TestIncidentPersistence(DatabaseTestCase):

    def test_insert_incident_created(self):
        result = db.insert_incident(make_incident(), db_file=self.db_file)

        self.assertEqual(result, "created")
        self.assertIsNotNone(
            db.get_incident("incident-001", db_file=self.db_file)
        )

    def test_unchanged_incident_reported_unchanged(self):
        db.insert_incident(make_incident(), db_file=self.db_file)

        result = db.insert_incident(make_incident(), db_file=self.db_file)

        self.assertEqual(result, "unchanged")

    def test_updated_incident_preserves_created_at(self):
        db.insert_incident(make_incident(), db_file=self.db_file)

        first = db.get_incident("incident-001", db_file=self.db_file)

        result = db.insert_incident(
            make_incident(
                incident_type="correlated_attack",
                severity="critical",
                alert_count=2,
                alert_ids=["alert-001", "alert-002"],
            ),
            db_file=self.db_file,
        )

        updated = db.get_incident("incident-001", db_file=self.db_file)

        self.assertEqual(result, "updated")
        self.assertEqual(updated["created_at"], first["created_at"])
        self.assertIsNotNone(updated["updated_at"])
        self.assertEqual(updated["severity"], "critical")

    def test_incident_identity_stable(self):
        db.insert_incident(make_incident(), db_file=self.db_file)

        db.insert_incident(
            make_incident(severity="critical", alert_count=3),
            db_file=self.db_file,
        )

        # The row is still keyed by the same incident_id.
        self.assertEqual(
            len(db.query_incidents(db_file=self.db_file)),
            1,
        )

    def test_incident_links_recorded(self):
        for offset in (0, 1):
            db.insert_event(
                make_event(offset, event_id=f"event-{offset}"),
                db_file=self.db_file,
            )

        db.insert_alert(make_alert(), db_file=self.db_file)
        db.insert_incident(make_incident(), db_file=self.db_file)

        with db.get_connection(self.db_file) as connection:
            event_rows = connection.execute(
                "SELECT event_id FROM incident_events "
                "WHERE incident_id = ?",
                ("incident-001",),
            ).fetchall()

            alert_rows = connection.execute(
                "SELECT alert_id FROM incident_alerts "
                "WHERE incident_id = ?",
                ("incident-001",),
            ).fetchall()

        self.assertEqual(
            {row["event_id"] for row in event_rows},
            {"event-0", "event-1"},
        )
        self.assertEqual(
            {row["alert_id"] for row in alert_rows},
            {"alert-001"},
        )


class TestReferentialIntegrity(DatabaseTestCase):

    def test_foreign_keys_enforced_on_incident_alerts(self):
        with db.get_connection(self.db_file) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO incident_alerts "
                    "(incident_id, alert_id) VALUES (?, ?)",
                    ("incident-unknown", "alert-unknown"),
                )

    def test_cascading_delete_removes_links(self):
        db.insert_event(make_event(event_id="event-0"), db_file=self.db_file)
        db.insert_alert(make_alert(), db_file=self.db_file)
        db.insert_incident(make_incident(), db_file=self.db_file)

        with db.get_connection(self.db_file) as connection:
            connection.execute(
                "DELETE FROM incidents WHERE incident_id = ?",
                ("incident-001",),
            )

        with db.get_connection(self.db_file) as connection:
            remaining = connection.execute(
                "SELECT COUNT(*) AS total FROM incident_events"
            ).fetchone()

        self.assertEqual(remaining["total"], 0)


class TestDashboardQueries(DatabaseTestCase):

    def test_summary_counts(self):
        db.insert_event(make_event(event_id="e1"), db_file=self.db_file)
        db.insert_event(
            make_event(event_id="e2", event_type="http_sqli_probe"),
            db_file=self.db_file,
        )
        db.insert_alert(make_alert(), db_file=self.db_file)
        db.insert_incident(make_incident(), db_file=self.db_file)

        counts = db.summary_counts(db_file=self.db_file)

        self.assertEqual(counts["events"], 2)
        self.assertEqual(counts["alerts"], 1)
        self.assertEqual(counts["incidents"], 1)
        self.assertEqual(counts["events_by_service"].get("ssh"), 1)
        self.assertEqual(counts["events_by_service"].get("http"), 1)

    def test_query_incidents_filter_by_severity(self):
        db.insert_incident(make_incident(), db_file=self.db_file)
        db.insert_incident(
            make_incident(
                incident_id="incident-002",
                severity="medium",
            ),
            db_file=self.db_file,
        )

        incidents = db.query_incidents(
            severity="medium",
            db_file=self.db_file,
        )

        self.assertEqual(len(incidents), 1)
        self.assertEqual(
            incidents[0]["incident_id"],
            "incident-002",
        )


if __name__ == "__main__":
    unittest.main()
