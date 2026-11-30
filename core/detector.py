import json
import uuid
import hashlib

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path


# =====================================================
# CONFIGURATION
# =====================================================

BASE_DIR = Path(__file__).resolve().parents[1]

EVENT_FILE = BASE_DIR / "logs" / "ssh_events.jsonl"
ALERT_FILE = BASE_DIR / "logs" / "ssh_alerts.jsonl"
INCIDENT_FILE = BASE_DIR / "logs" / "ssh_incidents.jsonl"

CORRELATION_WINDOW = 900  # 15 minutes

# Detection thresholds

RAPID_THRESHOLD = 5
RAPID_WINDOW = 60

SLOW_THRESHOLD = 10
SLOW_WINDOW = 900

ENUMERATION_THRESHOLD = 5
ENUMERATION_WINDOW = 900

DISTRIBUTED_THRESHOLD = 5
DISTRIBUTED_WINDOW = 900



def prepare_events(events):
    """
    Normalise raw and pre-processed events so the detector
    can accept both JSONL records and test data.
    """
    prepared = []

    for index, event in enumerate(events):
        if event.get("event_type") != "authentication_attempt":
            continue

        timestamp = event.get("_parsed_time") or event.get("timestamp")

        try:
            if isinstance(timestamp, str):
                timestamp = datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                )

            if not isinstance(timestamp, datetime):
                continue

            # Treat timestamps without timezone information as UTC.
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)

        except (ValueError, TypeError):
            continue

        normalised = dict(event)

        normalised["_parsed_time"] = timestamp
        normalised["_event_id"] = (
            event.get("_event_id")
            or event.get("event_id")
            or f"event-{index + 1}"
        )

        normalised["source_ip"] = event.get("source_ip", "unknown")
        normalised["username"] = event.get("username", "unknown")

        prepared.append(normalised)

    return sorted(
        prepared,
        key=lambda event: event["_parsed_time"]
    )


# =====================================================
# EVENT LOADER
# =====================================================

def load_events():

    if not EVENT_FILE.exists():
        print("[!] SSH event log does not exist.")
        return []

    events = []

    with EVENT_FILE.open("r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            try:
                event = json.loads(line)

                if event.get("event_type") != "authentication_attempt":
                    continue

                timestamp = event.get("timestamp")
                source_ip = event.get("source_ip")
                username = event.get("username")

                if not timestamp or not source_ip or not username:
                    continue

                event_time = datetime.fromisoformat(timestamp)

                if event_time.tzinfo is None:
                    event_time = event_time.replace(
                        tzinfo=timezone.utc
                    )

                event["_parsed_time"] = event_time

                # Support older events without event IDs.
                event["_event_id"] = event.get(
                    "event_id",
                    f"legacy-{line_number}"
                )

                events.append(event)

            except (json.JSONDecodeError, ValueError, TypeError):
                print(
                    f"[!] Skipping invalid event at line {line_number}"
                )

    return sorted(
        events,
        key=lambda event: event["_parsed_time"]
    )


# =====================================================
# ALERT GENERATOR
# =====================================================

def build_dedup_key(alert):
    """
    Generate a stable fingerprint for an alert.

    The same rule, detection key and first attempt
    timestamp produce the same fingerprint.
    """
    raw_key = (
        f"{alert['rule_id']}|"
        f"{alert['detection_key']}|"
        f"{alert['first_attempt']}"
    )

    return hashlib.sha256(
        raw_key.encode("utf-8")
    ).hexdigest()


def create_alert(
    rule_id,
    alert_type,
    severity,
    detection_key,
    matching_events,
    threshold,
    window_seconds,
    description
):
    first_time = matching_events[0]["_parsed_time"]
    last_time = matching_events[-1]["_parsed_time"]

    source_ips = sorted({
        event["source_ip"]
        for event in matching_events
    })

    targeted_usernames = sorted({
        event["username"]
        for event in matching_events
    })

    source_event_ids = sorted({
        event["_event_id"]
        for event in matching_events
    })

    alert = {
        "alert_id": str(uuid.uuid4()),
        "event_type": "security_alert",

        "rule_id": rule_id,
        "alert_type": alert_type,
        "severity": severity,
        "detection_key": detection_key,

        # Attempt statistics
        "attempt_count": len(matching_events),
        "threshold": threshold,
        "window_seconds": window_seconds,

        # Investigation context
        "source_ips": source_ips,
        "unique_source_ip_count": len(source_ips),

        "targeted_usernames": targeted_usernames,
        "unique_username_count": len(targeted_usernames),

        "attack_duration_seconds": round(
            (last_time - first_time).total_seconds(),
            2
        ),

        # Evidence
        "source_event_ids": source_event_ids,

        "first_attempt": first_time.isoformat(),
        "last_attempt": last_time.isoformat(),

        "description": description,

        "investigation_summary": (
            f"{alert_type.replace('_', ' ').title()}: "
            f"{len(matching_events)} authentication attempts "
            f"involved {len(source_ips)} source IP(s) and "
            f"{len(targeted_usernames)} username(s)."
        ),

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat()
    }

    alert["dedup_key"] = build_dedup_key(alert)

    return alert



# =====================================================
# DETECTION ENGINE
# =====================================================

def detect_attacks(events):
    events = prepare_events(events)

    alerts = []

    # Authentication history grouped by source IP.
    ip_history = defaultdict(deque)

    # Authentication history grouped by username.
    username_history = defaultdict(deque)

    # Prevent repeated alerts for the same rule and key.
    triggered = set()

    for event in events:

        timestamp = event["_parsed_time"]
        source_ip = event["source_ip"]
        username = event["username"]

        # Add event to both tracking structures.
        ip_history[source_ip].append(event)
        username_history[username].append(event)

        # =================================================
        # RULE 1: RAPID BRUTE FORCE
        # =================================================

        ip_events = ip_history[source_ip]

        rapid_cutoff = timestamp - timedelta(
            seconds=RAPID_WINDOW
        )

        rapid_events = [
            attempt for attempt in ip_events
            if attempt["_parsed_time"] >= rapid_cutoff
        ]

        if len(rapid_events) >= RAPID_THRESHOLD:

            rule_key = ("SSH-001", source_ip)

            if rule_key not in triggered:

                alerts.append(create_alert(
                    rule_id="SSH-001",
                    alert_type="rapid_brute_force",
                    severity="high",
                    detection_key=source_ip,
                    matching_events=rapid_events,
                    threshold=RAPID_THRESHOLD,
                    window_seconds=RAPID_WINDOW,
                    description=(
                        f"Rapid SSH brute force detected "
                        f"from {source_ip}."
                    )
                ))

                triggered.add(rule_key)

        # =================================================
        # RULE 2: SLOW BRUTE FORCE
        # =================================================

        slow_cutoff = timestamp - timedelta(
            seconds=SLOW_WINDOW
        )

        while (
            ip_events
            and ip_events[0]["_parsed_time"] < slow_cutoff
        ):
            ip_events.popleft()

        slow_events = list(ip_events)

        if len(slow_events) >= SLOW_THRESHOLD:

            rule_key = ("SSH-002", source_ip)

            if rule_key not in triggered:

                alerts.append(create_alert(
                    rule_id="SSH-002",
                    alert_type="slow_brute_force",
                    severity="high",
                    detection_key=source_ip,
                    matching_events=slow_events,
                    threshold=SLOW_THRESHOLD,
                    window_seconds=SLOW_WINDOW,
                    description=(
                        f"Slow SSH brute force detected "
                        f"from {source_ip}."
                    )
                ))

                triggered.add(rule_key)

        # =================================================
        # RULE 3: USERNAME ENUMERATION
        # =================================================

        enumeration_cutoff = timestamp - timedelta(
            seconds=ENUMERATION_WINDOW
        )

        enumeration_events = [
            attempt for attempt in slow_events
            if attempt["_parsed_time"] >= enumeration_cutoff
        ]

        unique_usernames = {
            attempt["username"]
            for attempt in enumeration_events
        }

        if len(unique_usernames) >= ENUMERATION_THRESHOLD:

            rule_key = ("SSH-003", source_ip)

            if rule_key not in triggered:

                alerts.append(create_alert(
                    rule_id="SSH-003",
                    alert_type="username_enumeration",
                    severity="medium",
                    detection_key=source_ip,
                    matching_events=enumeration_events,
                    threshold=ENUMERATION_THRESHOLD,
                    window_seconds=ENUMERATION_WINDOW,
                    description=(
                        f"Username enumeration suspected "
                        f"from {source_ip}. "
                        f"{len(unique_usernames)} unique usernames "
                        f"were tested."
                    )
                ))

                triggered.add(rule_key)

        # =================================================
        # RULE 4: DISTRIBUTED BRUTE FORCE
        # =================================================

        username_events = username_history[username]

        distributed_cutoff = timestamp - timedelta(
            seconds=DISTRIBUTED_WINDOW
        )

        while (
            username_events
            and username_events[0]["_parsed_time"]
            < distributed_cutoff
        ):
            username_events.popleft()

        unique_ips = {
            attempt["source_ip"]
            for attempt in username_events
        }

        if len(unique_ips) >= DISTRIBUTED_THRESHOLD:

            rule_key = ("SSH-004", username)

            if rule_key not in triggered:

                alerts.append(create_alert(
                    rule_id="SSH-004",
                    alert_type="distributed_brute_force",
                    severity="high",
                    detection_key=username,
                    matching_events=list(username_events),
                    threshold=DISTRIBUTED_THRESHOLD,
                    window_seconds=DISTRIBUTED_WINDOW,
                    description=(
                        f"Distributed SSH attack suspected. "
                        f"{len(unique_ips)} different IP addresses "
                        f"targeted username '{username}'."
                    )
                ))

                triggered.add(rule_key)

    return alerts
    
# =====================================================
# INCIDENT CORRELATION
# =====================================================

SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4
}


def parse_alert_time(value):
    """Convert an alert timestamp into a timezone-aware datetime."""

    timestamp = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    return timestamp


def correlate_incidents(alerts, events):
    incidents = []
    """
    Group related security alerts into incidents.

    Alerts are related when:
    1. They share source event IDs, or
    2. They share a source IP and their activity is
       within the configured correlation window.

    Returns a list of incident dictionaries.
    """

    if not alerts:
        return []

    prepared_events = prepare_events(events)

    # Map event IDs to their original authentication events.
    event_lookup = {
        event["_event_id"]: event
        for event in prepared_events
    }

    enriched_alerts = []

    for alert in alerts:

        related_events = [
            event_lookup[event_id]
            for event_id in alert.get("source_event_ids", [])
            if event_id in event_lookup
        ]

        source_ips = {
            event["source_ip"]
            for event in related_events
        }

        usernames = {
            event["username"]
            for event in related_events
        }

        enriched_alerts.append({
            "alert": alert,
            "source_ips": source_ips,
            "usernames": usernames,
            "event_ids": set(alert.get("source_event_ids", [])),
            "first": parse_alert_time(alert["first_attempt"]),
            "last": parse_alert_time(alert["last_attempt"])
        })

    # Union-find structure for grouping related alerts.
    parents = list(range(len(enriched_alerts)))

    def find(index):
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]

        return index

    def union(first_index, second_index):
        first_root = find(first_index)
        second_root = find(second_index)

        if first_root != second_root:
            parents[second_root] = first_root

    # Compare every alert with every other alert.
    for i in range(len(enriched_alerts)):

        first_alert = enriched_alerts[i]

        for j in range(i + 1, len(enriched_alerts)):

            second_alert = enriched_alerts[j]

            shared_events = (
                first_alert["event_ids"]
                & second_alert["event_ids"]
            )

            shared_ips = (
                first_alert["source_ips"]
                & second_alert["source_ips"]
            )

            # Calculate the gap between activity intervals.
            if first_alert["last"] < second_alert["first"]:
                time_gap = (
                    second_alert["first"] - first_alert["last"]
                ).total_seconds()

            elif second_alert["last"] < first_alert["first"]:
                time_gap = (
                    first_alert["first"] - second_alert["last"]
                ).total_seconds()

            else:
                time_gap = 0

            same_source_within_window = (
                bool(shared_ips)
                and time_gap <= CORRELATION_WINDOW
            )

            if shared_events or same_source_within_window:
                union(i, j)

    # Collect alerts into connected groups.
    groups = {}

    for index, enriched in enumerate(enriched_alerts):

        root = find(index)

        groups.setdefault(root, []).append(enriched)

    incidents = []

    for group in groups.values():

        group_alerts = [
            item["alert"]
            for item in group
        ]

        all_ips = sorted({
            ip
            for item in group
            for ip in item["source_ips"]
        })

        all_usernames = sorted({
            username
            for item in group
            for username in item["usernames"]
        })

        all_rules = sorted({
            alert["rule_id"]
            for alert in group_alerts
        })

        all_alert_ids = sorted({
            alert["alert_id"]
            for alert in group_alerts
        })

        first_attempt = min(
            item["first"] for item in group
        )

        last_attempt = max(
            item["last"] for item in group
        )

        highest_severity = max(
            (
                alert.get("severity", "low")
                for alert in group_alerts
            ),
            key=lambda severity: SEVERITY_RANK.get(
                severity, 0
            )
        )

        # Stable incident identity for the same group of alerts.


        # Build a stable identity anchor for the incident.
        # The earliest alert determines the incident ID.
        
        identity_candidates = []

        for item in group:
            alert = item["alert"]

            stable_key = alert.get("dedup_key")

            # Support test alerts and older alert records.
            if not stable_key:
                source_identity = ",".join(
                    sorted(item["source_ips"])
                ) or alert.get("detection_key", "unknown")

                stable_key = "|".join([
                    alert.get("rule_id", "unknown"),
                    source_identity,
                    alert.get("first_attempt", "unknown"),
                    alert.get("last_attempt", "unknown")
                ])

            # IMPORTANT: This must be outside the if block.
            alert_time = parse_alert_time(
                alert.get("first_attempt")
                or alert.get("first_time")
                or alert.get("timestamp")
            )

            identity_candidates.append((
                alert_time,
                stable_key
            ))

        if not identity_candidates:
            continue

        anchor_key = min(
            identity_candidates,
            key=lambda candidate: (
                candidate[0] or datetime.max.replace(tzinfo=timezone.utc),
                candidate[1]
            )
        )[1]

        incident_id = hashlib.sha256(
            anchor_key.encode("utf-8")
        ).hexdigest()



        
        # Collect unique authentication evidence across the incident.
        incident_event_ids = sorted({
            event_id
            for item in group
            for event_id in item["event_ids"]
        })

        incident_event_count = len(incident_event_ids)

        incident = {
            "incident_id": incident_id,

            "incident_type": (
                "correlated_attack"
                if len(group_alerts) > 1
                else "single_detection"
            ),

            "severity": highest_severity,

            # Alert information
            "alert_count": len(group_alerts),
            "alert_ids": all_alert_ids,
            "detection_rules": all_rules,

            "alert_types": sorted({
            alert.get("alert_type", "unknown")
            for alert in group_alerts
            }),

            # Source and target information
            "source_ips": all_ips,
            "unique_source_ip_count": len(all_ips),

            "targeted_usernames": all_usernames,
            "unique_username_count": len(all_usernames),

            # Timeline
            "first_attempt": first_attempt.isoformat(),
            "last_attempt": last_attempt.isoformat(),

            "duration_seconds": round(
                (last_attempt - first_attempt).total_seconds(),
                2
            ),

            # Evidence
            "source_event_ids": incident_event_ids,
            "authentication_attempt_count": incident_event_count,

            "investigation_summary": (
                f"{len(group_alerts)} detection(s) were grouped "
                f"into one incident. "
                f"{incident_event_count} unique authentication "
                f"event(s) involved {len(all_ips)} source IP(s) "
                f"and {len(all_usernames)} username(s)."
            ),

            "timestamp": datetime.now(
                timezone.utc
            ).isoformat()
        }

        incidents.append(incident)

    return incidents


def load_saved_alerts():
    """
    Load previously persisted alerts from the JSONL file.
    These are the authoritative alert records used for
    incident correlation.
    """

    saved_alerts = []

    if not ALERT_FILE.exists():
        return saved_alerts

    with ALERT_FILE.open("r", encoding="utf-8") as file:

        for line in file:

            try:
                alert = json.loads(line)

                if alert.get("alert_id"):
                    saved_alerts.append(alert)

            except json.JSONDecodeError:
                continue

    return saved_alerts


def load_existing_incidents():
    """
    Load existing incidents from JSONL.

    Returns:
        A dictionary indexed by incident_id.
    """

    existing_incidents = {}

    if not INCIDENT_FILE.exists():
        return existing_incidents

    with INCIDENT_FILE.open("r", encoding="utf-8") as file:

        for line in file:

            try:
                incident = json.loads(line)

                incident_id = incident.get("incident_id")

                if incident_id:
                    existing_incidents[incident_id] = incident

            except json.JSONDecodeError:
                continue

    return existing_incidents



# =====================================================
# INCIDENT STORAGE
# =====================================================



def save_incidents(incidents):
    """
    Create new incidents or update existing incidents
    when their information changes.
    """

    INCIDENT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    existing_incidents = load_existing_incidents()

    new_incidents = []
    updated_incidents = []
    unchanged_count = 0

    for incident in incidents:

        incident_id = incident["incident_id"]
        existing = existing_incidents.get(incident_id)

        if existing is None:

            incident_to_save = dict(incident)

            incident_to_save["created_at"] = (
                incident.get("created_at")
                or incident["timestamp"]
            )

            incident_to_save["updated_at"] = None

            existing_incidents[incident_id] = incident_to_save
            new_incidents.append(incident_to_save)

            continue

        incident_to_update = dict(incident)

        # Preserve original creation information.
        incident_to_update["created_at"] = (
            existing.get("created_at")
            or existing.get("timestamp")
        )

        incident_to_update["timestamp"] = (
            existing.get("timestamp")
            or incident_to_update["timestamp"]
        )

        incident_to_update["incident_id"] = incident_id

        # Compare incident content without update metadata.
        existing_data = dict(existing)
        new_data = dict(incident_to_update)

        existing_data.pop("updated_at", None)
        new_data.pop("updated_at", None)

        if new_data != existing_data:

            incident_to_update["updated_at"] = (
                datetime.now(timezone.utc).isoformat()
            )

            existing_incidents[incident_id] = incident_to_update
            updated_incidents.append(incident_to_update)

        else:
            unchanged_count += 1

    if new_incidents or updated_incidents:

        with INCIDENT_FILE.open("w", encoding="utf-8") as file:

            for incident in existing_incidents.values():

                file.write(
                    json.dumps(incident) + "\n"
                )

    print(f"[+] Saved {len(new_incidents)} new incident(s).")
    print(f"[+] Updated {len(updated_incidents)} existing incident(s).")
    print(f"[+] Unchanged incidents: {unchanged_count}.")

    return new_incidents + updated_incidents



def reconcile_incidents(reconstructed_incidents, dry_run=False):
    """
    Reconcile reconstructed incidents with historical records.

    Matching priority:
    1. Exact incident ID.
    2. A unique match based on shared source event IDs.

    Ambiguous matches are not merged.
    """

    existing_incidents = load_existing_incidents()

    reconciled = []
    matched_existing_ids = set()
    changed = False

    for reconstructed in reconstructed_incidents:

        reconstructed_id = reconstructed["incident_id"]

        # First try an exact incident ID match.
        existing = existing_incidents.get(reconstructed_id)

        if existing and reconstructed_id not in matched_existing_ids:
            matched = existing

        else:
            # Otherwise, use shared authentication event IDs.
            new_event_ids = set(
                reconstructed.get("source_event_ids", [])
            )

            candidates = []

            if new_event_ids:
                for old_id, old_incident in existing_incidents.items():

                    if old_id in matched_existing_ids:
                        continue

                    old_event_ids = set(
                        old_incident.get("source_event_ids", [])
                    )

                    if new_event_ids.intersection(old_event_ids):
                        candidates.append(old_incident)

            if len(candidates) == 1:
                matched = candidates[0]

            elif len(candidates) > 1:
                print(
                    "[!] Ambiguous historical incident match. "
                    f"Not merging incident {reconstructed_id}."
                )
                reconciled.append(reconstructed)
                continue

            else:
                # No historical match: this is a new incident.
                reconciled.append(reconstructed)
                continue

        historical_id = matched["incident_id"]
        matched_existing_ids.add(historical_id)
        print(
            f"[+] Matched historical incident: "
            f"{historical_id}"
        )

        updated = dict(reconstructed)

        # Preserve historical identity and creation information.
        updated["incident_id"] = historical_id

        updated["created_at"] = (
            matched.get("created_at")
            or matched.get("timestamp")
            or reconstructed.get("timestamp")
        )

        updated["timestamp"] = (
            matched.get("timestamp")
            or reconstructed.get("timestamp")
        )

        updated["updated_at"] = matched.get("updated_at")

        # Compare the actual incident content.
        old_data = dict(matched)
        new_data = dict(updated)

        old_data.pop("updated_at", None)
        new_data.pop("updated_at", None)

        if old_data != new_data:

            updated["updated_at"] = (
                datetime.now(timezone.utc).isoformat()
            )

            existing_incidents[historical_id] = updated
            changed = True

        reconciled.append(updated)

    # Rewrite only if an existing incident actually changed.
    if changed and not dry_run:

        INCIDENT_FILE.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        with INCIDENT_FILE.open("w", encoding="utf-8") as file:

            for incident in existing_incidents.values():
                file.write(json.dumps(incident) + "\n")

    if dry_run:
        print("[+] DRY RUN: No incident records were modified.")

    print(
        f"[+] Reconciliation completed for "
        f"{len(reconciled)} reconstructed incident(s)."
    )

    return reconciled



# =====================================================
# ALERT STORAGE
# =====================================================

def save_alerts(alerts):
    """
    Append only new alerts.

    Existing alerts are checked using their deduplication
    keys so repeated detector executions do not create
    duplicate records.
    """

    ALERT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    existing_keys = set()

    # Load existing alerts.
    if ALERT_FILE.exists():

        with ALERT_FILE.open("r", encoding="utf-8") as file:

            for line in file:

                try:
                    existing = json.loads(line)

                    dedup_key = existing.get("dedup_key")

                    # Support alerts created before this upgrade.
                    if not dedup_key:
                        dedup_key = build_dedup_key(existing)

                    existing_keys.add(dedup_key)

                except (json.JSONDecodeError, KeyError):
                    continue

    new_alerts = []

    # Identify genuinely new alerts.
    for alert in alerts:

        dedup_key = alert.get("dedup_key")

        if not dedup_key:
            dedup_key = build_dedup_key(alert)

        if dedup_key in existing_keys:
            continue

        alert_to_save = dict(alert)
        alert_to_save["dedup_key"] = dedup_key

        new_alerts.append(alert_to_save)
        existing_keys.add(dedup_key)

    # Append new alerts without overwriting history.
    if new_alerts:

        with ALERT_FILE.open("a", encoding="utf-8") as file:

            for alert in new_alerts:
                file.write(
                    json.dumps(alert) + "\n"
                )

    print(
        f"[+] Saved {len(new_alerts)} new alert(s)."
    )

    print(
        f"[+] Skipped {len(alerts) - len(new_alerts)} duplicate alert(s)."
    )

    return new_alerts


# =====================================================
# MAIN EXECUTION
# =====================================================


def main():

    print("=" * 55)
    print("       SENTINELTRAP ADVANCED SSH DETECTOR")
    print("=" * 55)

    events = load_events()

    print(
        f"[+] Loaded {len(events)} authentication events."
    )


    alerts = detect_attacks(events)

    new_alerts = save_alerts(alerts)

    # Use persisted alerts as the source of truth.
    saved_alerts = load_saved_alerts()

    # Reconstruct incidents.
    incidents = correlate_incidents(saved_alerts, events)

    # Preview historical incident matches without modifying incident records.
    reconciled_incidents = reconcile_incidents(
        incidents,
        dry_run=False
    )

    # Save any new incidents from reconciliation.
    existing_incidents = load_existing_incidents()
    new_incidents = [
        inc for inc in reconciled_incidents
        if inc["incident_id"] not in existing_incidents
    ]
    if new_incidents:
        save_incidents(new_incidents)

    # Display newly saved alerts.
    if new_alerts:

        print("\n[!] DETECTION RESULTS")

        for alert in new_alerts:

            print("\n-----------------------------------")
            print(f"Alert ID: {alert['alert_id']}")
            print(f"Rule: {alert['rule_id']}")
            print(f"Type: {alert['alert_type']}")
            print(f"Severity: {alert['severity']}")

            print(f"Attempts: {alert['attempt_count']}")

            print(
                f"Source IPs: {', '.join(alert['source_ips'])}"
            )

            print(
                f"Targeted usernames: "
                f"{', '.join(alert['targeted_usernames'])}"
            )

            print(
                f"Attack duration: "
                f"{alert['attack_duration_seconds']} seconds"
            )

            print(
                f"Evidence events: "
                f"{len(alert['source_event_ids'])}"
            )

            print(
                f"Summary: {alert['investigation_summary']}"
            )

    else:

        print("\n[+] No new security alerts.")

    # Display reconstructed incidents from dry-run.
    if reconciled_incidents:

        print("\n[!] SECURITY INCIDENTS (DRY RUN)")

        for incident in reconciled_incidents:

            print("\n===================================")

            print(f"Incident ID: {incident['incident_id']}")
            print(f"Type: {incident['incident_type']}")
            print(f"Severity: {incident['severity']}")

            print(f"Alerts grouped: {incident['alert_count']}")

            print(
                f"Rules: {', '.join(incident['detection_rules'])}"
            )

            print(
                f"Source IPs: {', '.join(incident['source_ips'])}"
            )

            print(
                f"Targeted usernames: "
                f"{', '.join(incident['targeted_usernames'])}"
            )

            print(
                f"Authentication events: "
                f"{incident['authentication_attempt_count']}"
            )

            print(
                f"Duration: {incident['duration_seconds']} seconds"
            )

            print(
                f"Summary: {incident['investigation_summary']}"
            )

    else:

        print("\n[+] No new security incidents.")

    print("\n[+] Detection process completed.")


# =====================================================
# ENTRY POINT
# =====================================================

if __name__ == "__main__":
    main()
