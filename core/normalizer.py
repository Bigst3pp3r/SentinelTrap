# SentinelTrap Event Normalizer (normalizer.py)
# -------------------------------------------------------------------------
# Phase 3: Event collection and normalisation.
#
# Gives all honeypot services a common, canonical event format.
#
# Responsibilities:
#   - Normalise timestamps to timezone-aware UTC.
#   - Guarantee a stable source-event identifier (_event_id).
#   - Provide safe fallbacks for missing or legacy fields.
#   - Reject records that cannot be salvaged instead of crashing.
#   - Support both SSH authentication events and HTTP request events.
#
# The detector imports prepare_events()/load_events() from here so the
# normalisation logic lives in one place.
# -------------------------------------------------------------------------

import json
from datetime import datetime, timezone
from pathlib import Path


# =====================================================
# CONFIGURATION
# =====================================================

BASE_DIR = Path(__file__).resolve().parents[1]

SSH_EVENT_FILE = BASE_DIR / "logs" / "ssh_events.jsonl"
HTTP_EVENT_FILE = BASE_DIR / "logs" / "http_events.jsonl"


# =====================================================
# TIMESTAMP NORMALISATION
# =====================================================

def parse_timestamp(value):
    """
    Convert a timestamp value into a timezone-aware UTC datetime.

    Returns None when the value is missing, malformed, or of an
    unusable type. Naive timestamps are treated as UTC.
    """
    if isinstance(value, datetime):
        timestamp = value

    elif isinstance(value, str):
        try:
            timestamp = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
        except (ValueError, TypeError):
            return None

    else:
        return None

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    return timestamp


# =====================================================
# SSH EVENT NORMALISATION
# =====================================================

def normalise_ssh_event(event, index=0):
    """
    Normalise a single SSH authentication event.

    Returns a normalised copy of the event, or None when the record
    cannot be salvaged (wrong type, missing timestamp, non-attempt
    event types are filtered by the caller).
    """
    if not isinstance(event, dict):
        return None

    if event.get("event_type") != "authentication_attempt":
        return None

    timestamp = parse_timestamp(
        event.get("_parsed_time") or event.get("timestamp")
    )

    if timestamp is None:
        return None

    normalised = dict(event)

    normalised["_parsed_time"] = timestamp

    # Preserve source-event identifiers so alerts can be traced
    # back to raw events. Support current and legacy formats.
    normalised["_event_id"] = (
        event.get("_event_id")
        or event.get("event_id")
        or f"event-{index + 1}"
    )

    normalised["source_ip"] = event.get("source_ip", "unknown")
    normalised["username"] = event.get("username", "unknown")

    return normalised


def prepare_events(events):
    """
    Normalise raw and pre-processed SSH events so the detector can
    accept both JSONL records and test data.

    Malformed and irrelevant records are skipped silently; the
    remaining events are sorted chronologically.
    """
    prepared = []

    for index, event in enumerate(events):
        normalised = normalise_ssh_event(event, index)

        if normalised is not None:
            prepared.append(normalised)

    return sorted(
        prepared,
        key=lambda event: event["_parsed_time"]
    )


# =====================================================
# SSH EVENT LOADER
# =====================================================

def load_ssh_events(event_file=None):
    """
    Load SSH authentication events from a JSONL file.

    Invalid JSON, malformed timestamps, and missing required
    fields never crash the pipeline: bad lines are skipped.
    """
    event_file = event_file or SSH_EVENT_FILE

    if not event_file.exists():
        print("[!] SSH event log does not exist.")
        return []

    events = []

    with event_file.open("r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                print(
                    f"[!] Skipping invalid event at line {line_number}"
                )
                continue

            normalised = normalise_ssh_event(event, line_number - 1)

            if normalised is None:
                print(
                    f"[!] Skipping unusable event at line {line_number}"
                )
                continue

            # Legacy events without event IDs use the line number.
            if event.get("event_id") is None and event.get("_event_id") is None:
                normalised["_event_id"] = f"legacy-{line_number}"

            events.append(normalised)

    return sorted(
        events,
        key=lambda event: event["_parsed_time"]
    )


# =====================================================
# HTTP EVENT NORMALISATION
# =====================================================

REQUIRED_HTTP_FIELDS = ("event_type", "source_ip", "timestamp")


def normalise_http_event(event):
    """
    Normalise a single HTTP request event against the canonical
    schema. Returns the normalised copy, or None when required
    fields are missing or the record is unusable.
    """
    if not isinstance(event, dict):
        return None

    for field in REQUIRED_HTTP_FIELDS:
        if not event.get(field):
            return None

    timestamp = parse_timestamp(event["timestamp"])

    if timestamp is None:
        return None

    normalised = dict(event)

    normalised["_parsed_time"] = timestamp
    normalised["event_id"] = (
        event.get("event_id") or f"http-event-{id(event)}"
    )
    normalised.setdefault("source_ip", "unknown")
    normalised.setdefault("method", "GET")
    normalised.setdefault("path", "/")
    normalised.setdefault("classification", "generic_request")
    normalised.setdefault("is_suspicious", False)

    return normalised


def load_http_events():
    """
    Load HTTP request events from the JSONL log, skipping
    malformed records safely.
    """
    if not HTTP_EVENT_FILE.exists():
        print("[!] HTTP event log does not exist.")
        return []

    events = []

    with HTTP_EVENT_FILE.open("r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                print(
                    f"[!] Skipping invalid HTTP event at line {line_number}"
                )
                continue

            normalised = normalise_http_event(event)

            if normalised is not None:
                events.append(normalised)

    return sorted(
        events,
        key=lambda event: event["_parsed_time"]
    )
