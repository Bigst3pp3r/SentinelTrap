# SentinelTrap Event Normalizer - Test Suite (test_normalizer.py)
# -------------------------------------------------------------------------
# Phase 3 tests: raw, normalised, legacy, and malformed input.
# -------------------------------------------------------------------------

import unittest
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from core.normalizer import (
    parse_timestamp,
    normalise_ssh_event,
    prepare_events,
    load_ssh_events,
    normalise_http_event,
    load_http_events,
)


def make_event(offset_seconds=0, **overrides):
    timestamp = datetime.now(timezone.utc) + timedelta(
        seconds=offset_seconds
    )

    event = {
        "event_id": f"test-{offset_seconds}",
        "event_type": "authentication_attempt",
        "source_ip": "192.0.2.10",
        "username": "root",
        "timestamp": timestamp.isoformat(),
    }

    event.update(overrides)
    return event


class TestParseTimestamp(unittest.TestCase):

    def test_parses_iso_string(self):
        parsed = parse_timestamp("2026-11-19T05:01:51+00:00")
        self.assertIsInstance(parsed, datetime)
        self.assertEqual(parsed.tzinfo, timezone.utc)

    def test_parses_z_suffix(self):
        parsed = parse_timestamp("2026-11-19T05:01:51Z")
        self.assertEqual(parsed.tzinfo, timezone.utc)

    def test_naive_string_treated_as_utc(self):
        parsed = parse_timestamp("2026-11-19T05:01:51")
        self.assertEqual(parsed.tzinfo, timezone.utc)

    def test_passes_datetime_through(self):
        now = datetime.now(timezone.utc)
        self.assertEqual(parse_timestamp(now), now)

    def test_rejects_invalid_values(self):
        for value in (None, 12345, "not-a-date", ""):
            self.assertIsNone(parse_timestamp(value))


class TestSSHNormalisation(unittest.TestCase):

    def test_normalises_raw_event(self):
        event = make_event()
        normalised = normalise_ssh_event(event)

        self.assertIsNotNone(normalised)
        self.assertEqual(normalised["_event_id"], "test-0")
        self.assertEqual(normalised["source_ip"], "192.0.2.10")
        self.assertIsInstance(normalised["_parsed_time"], datetime)

    def test_fills_missing_fields_with_fallbacks(self):
        event = {
            "event_type": "authentication_attempt",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        normalised = normalise_ssh_event(event)

        self.assertEqual(normalised["source_ip"], "unknown")
        self.assertEqual(normalised["username"], "unknown")
        self.assertEqual(normalised["_event_id"], "event-1")

    def test_legacy_event_without_event_id_gets_fallback(self):
        event = make_event()
        event.pop("event_id")

        normalised = normalise_ssh_event(event, index=4)

        self.assertEqual(normalised["_event_id"], "event-5")

    def test_ignores_non_attempt_events(self):
        event = make_event(event_type="connection")
        self.assertIsNone(normalise_ssh_event(event))

    def test_rejects_missing_timestamp(self):
        event = make_event()
        event.pop("timestamp")

        self.assertIsNone(normalise_ssh_event(event))

    def test_rejects_non_dict_records(self):
        self.assertIsNone(normalise_ssh_event("not-a-dict"))

    def test_prepare_events_skips_malformed_and_sorts(self):
        good_first = make_event(offset_seconds=30)
        good_second = make_event(offset_seconds=0)
        malformed = "not-a-dict"

        events = [good_first, malformed, good_second]
        prepared = prepare_events(events)

        self.assertEqual(len(prepared), 2)
        self.assertLessEqual(
            prepared[0]["_parsed_time"],
            prepared[1]["_parsed_time"],
        )


class TestSSHEventLoader(unittest.TestCase):

    def test_loads_valid_and_skips_bad_lines(self):
        with TemporaryDirectory() as temp_dir:
            event_file = Path(temp_dir) / "ssh_events.jsonl"

            good = make_event()
            with event_file.open("w", encoding="utf-8") as file:
                file.write(json.dumps(good) + "\n")
                file.write("{invalid json\n")
                file.write(json.dumps({"event_type": "connection"}) + "\n")

            loaded = load_ssh_events(event_file)

            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]["event_id"], good["event_id"])

    def test_missing_file_returns_empty_list(self):
        self.assertEqual(
            load_ssh_events(Path("does-not-exist.jsonl")),
            [],
        )

    def test_legacy_events_get_line_number_ids(self):
        with TemporaryDirectory() as temp_dir:
            event_file = Path(temp_dir) / "ssh_events.jsonl"

            legacy = make_event()
            legacy.pop("event_id")

            with event_file.open("w", encoding="utf-8") as file:
                file.write(json.dumps(legacy) + "\n")

            loaded = load_ssh_events(event_file)

            self.assertEqual(loaded[0]["_event_id"], "legacy-1")


class TestHTTPNormalisation(unittest.TestCase):

    def test_normalises_http_event(self):
        event = {
            "event_type": "http_sqli_probe",
            "source_ip": "192.0.2.10",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "method": "GET",
            "path": "/",
        }

        normalised = normalise_http_event(event)

        self.assertIsNotNone(normalised)
        self.assertEqual(normalised["classification"], "generic_request")
        self.assertFalse(normalised["is_suspicious"])
        self.assertIsInstance(normalised["_parsed_time"], datetime)

    def test_rejects_http_event_missing_required_fields(self):
        event = {"event_type": "http_generic_request"}

        self.assertIsNone(normalise_http_event(event))

    def test_load_http_events_missing_file(self):
        with patch(
            "core.normalizer.HTTP_EVENT_FILE",
            Path("does-not-exist.jsonl"),
        ):
            self.assertEqual(load_http_events(), [])


if __name__ == "__main__":
    unittest.main()
