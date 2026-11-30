# SentinelTrap SSH Threat Detector - Test Suite (test_detector.py)
# -------------------------------------------------------------------------
# Unit tests for the advanced SSH brute-force detection engine in
# core/detector.py. Tests cover all four detection rules:
#
#   1. Rapid Brute Force (SSH-001)  – 5+ failures within 60 seconds
#   2. Slow Brute Force (SSH-002)   – 10+ failures within 15 minutes
#   3. Username Enumeration (SSH-003) – 5+ distinct usernames within 15 minutes
#   4. Distributed Brute Force (SSH-004) – 5+ unique IPs targeting one username within 15 minutes
#
# Each test function creates synthetic authentication_attempt events via
# the `make_events()` helper and verifies that the correct alert_type
# appears in the output of `detect_attacks()`.
#
# Helper: make_events(count, ip_source, usernames, interval)
#   Generates `count` events from the given IP source (string or callable
#   returning IPs per index), cycling through the usernames list, spaced
#   by `interval` seconds. Timestamps are UTC and use ISO 8601 format.
#
# -------------------------------------------------------------------------
#

import unittest
import json


from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from datetime import datetime, timedelta, timezone

from core.detector import (
    detect_attacks,
    correlate_incidents,
    save_alerts,
    save_incidents, reconcile_incidents
)



def make_events(count, ip, usernames, interval):

    start = datetime.now(timezone.utc)
    events = []

    for i in range(count):

        events.append({
            "event_id": f"test-{i}",
            "event_type": "authentication_attempt",
            "source_ip": ip(i) if callable(ip) else ip,
            "username": usernames[i % len(usernames)],
            "timestamp": (
                start + timedelta(seconds=i * interval)
            ).isoformat()
        })

    return events


class TestSSHDetection(unittest.TestCase):

    def test_rapid_brute_force(self):

        events = make_events(
            5, "192.0.2.10", ["root"], 5
        )

        alerts = detect_attacks(events)

        self.assertIn(
            "rapid_brute_force",
            [a["alert_type"] for a in alerts]
        )

    def test_slow_brute_force(self):

        events = make_events(
            10, "192.0.2.20", ["root"], 90
        )

        alerts = detect_attacks(events)

        self.assertIn(
            "slow_brute_force",
            [a["alert_type"] for a in alerts]
        )

        self.assertNotIn(
            "rapid_brute_force",
            [a["alert_type"] for a in alerts]
        )

    def test_username_enumeration(self):

        events = make_events(
            5,
            "192.0.2.30",
            ["root", "admin", "ubuntu", "test", "guest"],
            120
        )

        alerts = detect_attacks(events)

        self.assertIn(
            "username_enumeration",
            [a["alert_type"] for a in alerts]
        )

    def test_distributed_brute_force(self):

        ips = [
            "192.0.2.1",
            "192.0.2.2",
            "192.0.2.3",
            "192.0.2.4",
            "192.0.2.5"
        ]

        events = make_events(
            5,
            lambda i: ips[i],
            ["admin"],
            10
        )

        alerts = detect_attacks(events)

        self.assertIn(
            "distributed_brute_force",
            [a["alert_type"] for a in alerts]
        )

    def test_alert_deduplication(self):

        with TemporaryDirectory() as temp_dir:

            alert_file = Path(temp_dir) / "alerts.jsonl"

            test_alert = {
                "alert_id": "test-alert-001",
                "rule_id": "SSH-001",
                "alert_type": "rapid_brute_force",
                "detection_key": "192.0.2.10",
                "first_attempt": "2026-11-19T09:00:00+00:00"
            }

            with patch("core.detector.ALERT_FILE", alert_file):

                first_run = save_alerts([test_alert])
                second_run = save_alerts([test_alert])

                self.assertEqual(len(first_run), 1)
                self.assertEqual(len(second_run), 0)

                with alert_file.open("r", encoding="utf-8") as file:
                    saved_lines = file.readlines()

                self.assertEqual(len(saved_lines), 1)

    
    def test_related_alerts_are_grouped(self):

        events = make_events(
            2,
            "192.0.2.50",
            ["root", "admin"],
            10
        )

        alerts = [
            {
                "alert_id": "alert-001",
                "rule_id": "SSH-001",
                "severity": "high",
                "source_event_ids": ["test-0"],
                "first_attempt": events[0]["timestamp"],
                "last_attempt": events[0]["timestamp"]
            },
            {
                "alert_id": "alert-002",
                "rule_id": "SSH-003",
                "severity": "medium",
                "source_event_ids": ["test-1"],
                "first_attempt": events[1]["timestamp"],
                "last_attempt": events[1]["timestamp"]
            }
        ]

        incidents = correlate_incidents(alerts, events)

        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["alert_count"], 2)
        self.assertEqual(
            incidents[0]["incident_type"],
            "correlated_attack"
        )
        self.assertEqual(
            incidents[0]["severity"],
            "high"
        )
        self.assertEqual(
            incidents[0]["detection_rules"],
            ["SSH-001", "SSH-003"]
        )

    

    def test_incident_id_remains_stable_when_alert_joins(self):

        events = make_events(
            3,
            "192.0.2.50",
            ["root", "admin", "operator"],
            10
        )

        alerts = [
            {
                "alert_id": "alert-001",
                "rule_id": "SSH-001",
                "severity": "high",
                "dedup_key": "stable-anchor-001",
                "source_event_ids": ["test-0"],
                "first_attempt": events[0]["timestamp"],
                "last_attempt": events[0]["timestamp"]
            },
            {
                "alert_id": "alert-002",
                "rule_id": "SSH-003",
                "severity": "medium",
                "dedup_key": "stable-anchor-002",
                "source_event_ids": ["test-1"],
                "first_attempt": events[1]["timestamp"],
                "last_attempt": events[1]["timestamp"]
            }
        ]

        # First correlation: two related alerts.
        first_result = correlate_incidents(alerts, events)

        self.assertEqual(len(first_result), 1)

        original_incident_id = first_result[0]["incident_id"]

        # A third alert joins the same attack.
        alerts.append({
            "alert_id": "alert-003",
            "rule_id": "SSH-002",
            "severity": "high",
            "dedup_key": "stable-anchor-003",
            "source_event_ids": ["test-2"],
            "first_attempt": events[2]["timestamp"],
            "last_attempt": events[2]["timestamp"]
        })

        # Correlate again with the additional alert.
        updated_result = correlate_incidents(alerts, events)

        self.assertEqual(len(updated_result), 1)

        self.assertEqual(
            updated_result[0]["incident_id"],
            original_incident_id
        )

        self.assertEqual(
            updated_result[0]["alert_count"],
            3
        )


    def test_unrelated_alerts_remain_separate(self):

        events = make_events(
            2,
            lambda i: (
                "192.0.2.60"
                if i == 0
                else "192.0.2.61"
            ),
            ["root", "admin"],
            10
        )

        alerts = [
            {
                "alert_id": "alert-003",
                "rule_id": "SSH-001",
                "severity": "high",
                "source_event_ids": ["test-0"],
                "first_attempt": events[0]["timestamp"],
                "last_attempt": events[0]["timestamp"]
            },
            {
                "alert_id": "alert-004",
                "rule_id": "SSH-002",
                "severity": "high",
                "source_event_ids": ["test-1"],
                "first_attempt": events[1]["timestamp"],
                "last_attempt": events[1]["timestamp"]
            }
        ]

        incidents = correlate_incidents(alerts, events)

        self.assertEqual(len(incidents), 2)

        self.assertTrue(
            all(
                incident["incident_type"] == "single_detection"
                for incident in incidents
            )
        )

    
    def test_alert_contains_investigation_context(self):

        events = make_events(
            5,
            "192.0.2.70",
            ["root", "admin"],
            5
        )

        alerts = detect_attacks(events)

        rapid_alerts = [
            alert for alert in alerts
            if alert["alert_type"] == "rapid_brute_force"
        ]

        self.assertTrue(rapid_alerts)

        alert = rapid_alerts[0]

        self.assertEqual(
            alert["source_ips"],
            ["192.0.2.70"]
        )

        self.assertEqual(
            alert["targeted_usernames"],
            ["admin", "root"]
        )

        self.assertEqual(
            alert["unique_source_ip_count"],
            1
        )

        self.assertEqual(
            alert["unique_username_count"],
            2
        )

        self.assertEqual(
            alert["attack_duration_seconds"],
            20.0
        )

        self.assertEqual(
            len(alert["source_event_ids"]),
            5
        )

        self.assertIn(
            "investigation_summary",
            alert
        )


    def test_incident_contains_investigation_context(self):

        events = make_events(
            2,
            "192.0.2.80",
            ["root", "admin"],
            10
        )

        alerts = [
            {
                "alert_id": "alert-context-001",
                "rule_id": "SSH-001",
                "alert_type": "rapid_brute_force",
                "severity": "high",
                "source_event_ids": ["test-0"],
                "first_attempt": events[0]["timestamp"],
                "last_attempt": events[0]["timestamp"]
            },
            {
                "alert_id": "alert-context-002",
                "rule_id": "SSH-003",
                "alert_type": "username_enumeration",
                "severity": "medium",
                "source_event_ids": ["test-1"],
                "first_attempt": events[1]["timestamp"],
                "last_attempt": events[1]["timestamp"]
            }
        ]

        incidents = correlate_incidents(alerts, events)

        self.assertEqual(len(incidents), 1)

        incident = incidents[0]

        self.assertEqual(
            incident["unique_source_ip_count"],
            1
        )

        self.assertEqual(
            incident["unique_username_count"],
            2
        )

        self.assertEqual(
            incident["authentication_attempt_count"],
            2
        )

        self.assertEqual(
            incident["targeted_usernames"],
            ["admin", "root"]
        )

        self.assertIn(
            "investigation_summary",
            incident
        )



    def test_new_incident_is_saved(self):

        with TemporaryDirectory() as temp_dir:

            incident_file = Path(temp_dir) / "incidents.jsonl"

            incident = {
                "incident_id": "incident-001",
                "incident_type": "single_detection",
                "severity": "high",
                "alert_count": 1,
                "alert_ids": ["alert-001"],
                "timestamp": "2026-11-20T10:00:00+00:00"
            }

            with patch("core.detector.INCIDENT_FILE", incident_file):

                saved = save_incidents([incident])

                self.assertEqual(len(saved), 1)
                self.assertTrue(incident_file.exists())

                with incident_file.open("r", encoding="utf-8") as file:
                    records = [json.loads(line) for line in file]

                self.assertEqual(len(records), 1)
                self.assertEqual(
                    records[0]["incident_id"],
                    "incident-001"
                )
                self.assertIsNotNone(records[0]["created_at"])
                self.assertIsNone(records[0]["updated_at"])



    def test_existing_incident_is_updated(self):

        with TemporaryDirectory() as temp_dir:

            incident_file = Path(temp_dir) / "incidents.jsonl"

            original = {
                "incident_id": "incident-002",
                "incident_type": "single_detection",
                "severity": "medium",
                "alert_count": 1,
                "alert_ids": ["alert-001"],
                "timestamp": "2026-11-20T10:00:00+00:00"
            }

            updated = {
                "incident_id": "incident-002",
                "incident_type": "correlated_attack",
                "severity": "high",
                "alert_count": 2,
                "alert_ids": ["alert-001", "alert-002"],
                "timestamp": "2026-11-20T10:00:00+00:00"
            }

            with patch("core.detector.INCIDENT_FILE", incident_file):

                save_incidents([original])

                with incident_file.open("r", encoding="utf-8") as file:
                    first_record = json.loads(file.readline())

                updated_results = save_incidents([updated])

                with incident_file.open("r", encoding="utf-8") as file:
                    records = [json.loads(line) for line in file]

                self.assertEqual(len(updated_results), 1)
                self.assertEqual(len(records), 1)

                self.assertEqual(records[0]["severity"], "high")
                self.assertEqual(records[0]["alert_count"], 2)

                self.assertEqual(
                    records[0]["created_at"],
                    first_record["created_at"]
                )

                self.assertIsNotNone(records[0]["updated_at"])

    
    def test_unchanged_incident_is_not_updated(self):

        with TemporaryDirectory() as temp_dir:

            incident_file = Path(temp_dir) / "incidents.jsonl"

            incident = {
                "incident_id": "incident-003",
                "incident_type": "single_detection",
                "severity": "high",
                "alert_count": 1,
                "alert_ids": ["alert-001"],
                "timestamp": "2026-11-20T10:00:00+00:00"
            }

            with patch("core.detector.INCIDENT_FILE", incident_file):

                save_incidents([incident])

                with incident_file.open("r", encoding="utf-8") as file:
                    original_content = file.read()

                unchanged_results = save_incidents([incident])

                with incident_file.open("r", encoding="utf-8") as file:
                    current_content = file.read()

                self.assertEqual(len(unchanged_results), 0)

                self.assertEqual(
                    original_content,
                    current_content
                )

    
    def test_incident_identity_is_preserved(self):

        with TemporaryDirectory() as temp_dir:

            incident_file = Path(temp_dir) / "incidents.jsonl"

            original = {
                "incident_id": "incident-004",
                "incident_type": "single_detection",
                "severity": "medium",
                "alert_count": 1,
                "alert_ids": ["alert-001"],
                "timestamp": "2026-11-20T10:00:00+00:00"
            }

            updated = {
                "incident_id": "incident-004",
                "incident_type": "correlated_attack",
                "severity": "high",
                "alert_count": 2,
                "alert_ids": ["alert-001", "alert-002"],
                "timestamp": "2026-11-20T10:00:00+00:00"
            }

            with patch("core.detector.INCIDENT_FILE", incident_file):

                save_incidents([original])

                save_incidents([updated])

                with incident_file.open("r", encoding="utf-8") as file:
                    records = [json.loads(line) for line in file]

                self.assertEqual(len(records), 1)

                self.assertEqual(
                    records[0]["incident_id"],
                    "incident-004"
                )

    
    def test_reconciliation_preserves_existing_incident_id(self):

        with TemporaryDirectory() as temp_dir:

            incident_file = Path(temp_dir) / "incidents.jsonl"

            original = {
                "incident_id": "incident-001",
                "alert_ids": ["alert-001"],
                "severity": "medium",
                "alert_count": 1,
                "timestamp": "2026-11-20T10:00:00+00:00",
                "created_at": "2026-11-20T10:00:00+00:00",
                "updated_at": None
            }

            with incident_file.open("w", encoding="utf-8") as file:
                file.write(json.dumps(original) + "\n")

            reconstructed = {
                "incident_id": "incident-001",
                "alert_ids": ["alert-001", "alert-002"],
                "severity": "high",
                "alert_count": 2,
                "timestamp": "2026-11-20T10:00:00+00:00"
            }

            with patch("core.detector.INCIDENT_FILE", incident_file):
                result = reconcile_incidents([reconstructed])

            self.assertEqual(len(result), 1)
            self.assertEqual(result[0]["incident_id"], "incident-001")
            self.assertEqual(result[0]["alert_count"], 2)
            self.assertEqual(result[0]["severity"], "high")
            self.assertEqual(
                result[0]["created_at"],
                original["created_at"]
            )
            self.assertIsNotNone(result[0]["updated_at"])


    def test_reconciliation_leaves_unrelated_incidents_untouched(self):

        with TemporaryDirectory() as temp_dir:

            incident_file = Path(temp_dir) / "incidents.jsonl"

            original = {
                "incident_id": "incident-unrelated",
                "alert_ids": ["alert-999"],
                "severity": "low",
                "alert_count": 1,
                "timestamp": "2026-11-20T09:00:00+00:00"
            }

            with incident_file.open("w", encoding="utf-8") as file:
                file.write(json.dumps(original) + "\n")

            reconstructed = {
                "incident_id": "incident-new",
                "alert_ids": ["alert-001"],
                "severity": "high",
                "alert_count": 1,
                "timestamp": "2026-11-20T10:00:00+00:00"
            }

            with patch("core.detector.INCIDENT_FILE", incident_file):
                result = reconcile_incidents([reconstructed])

            self.assertEqual(len(result), 1)
            self.assertEqual(result[0]["incident_id"], "incident-new")

            with incident_file.open("r", encoding="utf-8") as file:
                saved = [
                    json.loads(line)
                    for line in file
                ]

            self.assertEqual(len(saved), 1)
            self.assertEqual(
                saved[0]["incident_id"],
                "incident-unrelated"
            )


    
    def test_reconciliation_matches_historical_incident_by_event_ids(self):

        with TemporaryDirectory() as temp_dir:

            incident_file = Path(temp_dir) / "incidents.jsonl"

            original = {
                "incident_id": "historical-incident-001",
                "alert_ids": ["old-alert-001"],
                "source_event_ids": ["event-001", "event-002"],
                "severity": "medium",
                "alert_count": 1,
                "timestamp": "2026-11-20T10:00:00+00:00",
                "created_at": "2026-11-20T10:00:00+00:00",
                "updated_at": None
            }

            with incident_file.open("w", encoding="utf-8") as file:
                file.write(json.dumps(original) + "\n")

            reconstructed = {
                "incident_id": "new-generated-incident-id",
                "alert_ids": ["new-alert-001", "new-alert-002"],
                "source_event_ids": ["event-001", "event-002", "event-003"],
                "severity": "high",
                "alert_count": 2,
                "timestamp": "2026-11-30T10:00:00+00:00"
            }

            with patch("core.detector.INCIDENT_FILE", incident_file):
                result = reconcile_incidents([reconstructed])

            self.assertEqual(len(result), 1)

            # Historical identity must survive reconciliation.
            self.assertEqual(
                result[0]["incident_id"],
                "historical-incident-001"
            )

            self.assertEqual(result[0]["alert_count"], 2)
            self.assertEqual(result[0]["severity"], "high")

            self.assertEqual(
                result[0]["created_at"],
                original["created_at"]
            )

            self.assertIsNotNone(result[0]["updated_at"])

            with incident_file.open("r", encoding="utf-8") as file:
                saved = [json.loads(line) for line in file]

            self.assertEqual(len(saved), 1)
            self.assertEqual(
                saved[0]["incident_id"],
                "historical-incident-001"
            )



if __name__ == "__main__":
    unittest.main()
