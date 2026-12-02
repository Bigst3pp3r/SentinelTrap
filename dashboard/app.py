# SentinelTrap Security Monitoring Dashboard (app.py)
# -------------------------------------------------------------------------
# Phase 9: Streamlit dashboard reading from the SQLite persistence layer
# (database/db.py). Provides overview, live activity, alerts, incidents,
# and source intelligence views with filters and export.
# -------------------------------------------------------------------------

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import streamlit as st

from database import db

# -------------------------------------------------------------------------
# PAGE CONFIG
# -------------------------------------------------------------------------

st.set_page_config(
    page_title="SentinelTrap",
    page_icon="\U0001F6E1",
    layout="wide",
)

st.title("\U0001F6E1 SentinelTrap — Security Monitoring Dashboard")
st.caption("SSH and HTTP honeypot threat monitoring — read-only view of persisted data")

# -------------------------------------------------------------------------
# DATABASE SELECTION
# -------------------------------------------------------------------------

DEFAULT_DB = Path(__file__).resolve().parents[1] / "database" / "sentineltrap.db"

db_file = st.sidebar.text_input(
    "Database file",
    value=str(DEFAULT_DB),
    help="Path to the SQLite database file.",
)

try:
    Path(db_file).resolve()
except Exception:
    st.sidebar.error("Invalid database path.")
    st.stop()

if not Path(db_file).exists():
    st.sidebar.warning("Database file does not exist yet. Run the honeypots and detector first.")
    st.stop()

# Initialize schema (idempotent)
try:
    db.init_database(db_file)
except Exception as exc:
    st.sidebar.error(f"Database error: {exc}")
    st.stop()

# -------------------------------------------------------------------------
# FILTERS (SIDEBAR)
# -------------------------------------------------------------------------

st.sidebar.header("Filters")

# Time range
time_range = st.sidebar.selectbox(
    "Time range",
    ["Last 24 hours", "Last 7 days", "Last 30 days", "All time"],
    index=2,
)

now = datetime.now(timezone.utc)
if time_range == "Last 24 hours":
    cutoff = now - timedelta(hours=24)
elif time_range == "Last 7 days":
    cutoff = now - timedelta(days=7)
elif time_range == "Last 30 days":
    cutoff = now - timedelta(days=30)
else:
    cutoff = None

# Service filter
service_filter = st.sidebar.multiselect(
    "Service",
    ["ssh", "http"],
    default=["ssh", "http"],
)

# Severity filter
severity_filter = st.sidebar.multiselect(
    "Severity",
    ["low", "medium", "high", "critical"],
    default=[],
)

# Rule filter
rule_filter = st.sidebar.multiselect(
    "Detection rule",
    ["SSH-001", "SSH-002", "SSH-003", "SSH-004"],
    default=[],
)

# Source IP filter
ip_filter = st.sidebar.text_input(
    "Source IP contains",
    value="",
    help="Filter events/alerts/incidents by source IP substring.",
)

# -------------------------------------------------------------------------
# HELPERS
# -------------------------------------------------------------------------

def _in_range(timestamp_str, cutoff):
    if cutoff is None or not timestamp_str:
        return True
    try:
        ts = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return ts >= cutoff
    except (ValueError, AttributeError):
        return True


def _matches_ip(value, ip_filter):
    if not ip_filter:
        return True
    return ip_filter.lower() in str(value).lower()


# -------------------------------------------------------------------------
# DATA LOADING
# -------------------------------------------------------------------------

events = db.query_events(limit=10000, db_file=db_file)
alerts = db.query_alerts(limit=10000, db_file=db_file)
incidents = db.query_incidents(limit=10000, db_file=db_file)

# Apply filters
if cutoff:
    events = [e for e in events if _in_range(e.get("timestamp"), cutoff)]
    alerts = [a for a in alerts if _in_range(a.get("first_attempt"), cutoff)]
    incidents = [i for i in incidents if _in_range(i.get("first_attempt"), cutoff)]

if service_filter:
    events = [e for e in events if e.get("service") in service_filter]

if severity_filter:
    alerts = [a for a in alerts if a.get("severity") in severity_filter]
    incidents = [i for i in incidents if i.get("severity") in severity_filter]

if rule_filter:
    alerts = [a for a in alerts if a.get("rule_id") in rule_filter]
    incidents = [i for i in incidents if any(r in rule_filter for r in i.get("detection_rules", []))]

if ip_filter:
    events = [e for e in events if _matches_ip(e.get("source_ip"), ip_filter)]
    alerts = [a for a in alerts if _matches_ip(",".join(a.get("source_ips", [])), ip_filter)]
    incidents = [i for i in incidents if _matches_ip(",".join(i.get("source_ips", [])), ip_filter)]

# -------------------------------------------------------------------------
# OVERVIEW
# -------------------------------------------------------------------------

st.header("Overview")

col1, col2, col3, col4 = st.columns(4)

with col1:
    st.metric("Total Events", len(events))

with col2:
    st.metric("Total Alerts", len(alerts))

with col3:
    st.metric("Total Incidents", len(incidents))

with col4:
    ssh_count = sum(1 for e in events if e.get("service") == "ssh")
    http_count = sum(1 for e in events if e.get("service") == "http")
    st.metric("SSH / HTTP Events", f"{ssh_count} / {http_count}")

# Activity over time (events per hour)
st.subheader("Activity Over Time")

if events:
    # Bucket events by hour
    from collections import Counter

    hour_buckets = Counter()
    for e in events:
        try:
            ts = datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            bucket = ts.replace(minute=0, second=0, microsecond=0)
            hour_buckets[bucket.isoformat()] += 1
        except (ValueError, KeyError, AttributeError):
            continue

    if hour_buckets:
        import pandas as pd

        df_activity = pd.DataFrame(
            sorted(hour_buckets.items()),
            columns=["hour", "count"],
        )
        df_activity["hour"] = pd.to_datetime(df_activity["hour"])
        st.line_chart(df_activity.set_index("hour"))
    else:
        st.info("No timestamped events to chart.")
else:
    st.info("No events in the selected time range.")

# Events by service
st.subheader("Events by Service")
if events:
    service_counts = {}
    for e in events:
        svc = e.get("service", "unknown")
        service_counts[svc] = service_counts.get(svc, 0) + 1

    st.bar_chart(service_counts)
else:
    st.info("No events to display.")

# Alerts by severity
st.subheader("Alerts by Severity")
if alerts:
    severity_counts = {}
    for a in alerts:
        sev = a.get("severity", "low")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    st.bar_chart(severity_counts)
else:
    st.info("No alerts to display.")

# -------------------------------------------------------------------------
# LIVE / RECENT ACTIVITY
# -------------------------------------------------------------------------

st.header("Recent Activity")

col_ssh, col_http = st.columns(2)

with col_ssh:
    st.subheader("SSH Events (Recent)")
    ssh_events = [e for e in events if e.get("service") == "ssh"][:10]
    if ssh_events:
        for e in ssh_events:
            with st.container():
                st.text(
                    f"{e.get('timestamp', '')} | "
                    f"{e.get('source_ip', 'unknown')} | "
                    f"{e.get('username', 'unknown')} | "
                    f"{e.get('event_type', 'unknown')}"
                )
    else:
        st.info("No SSH events.")

with col_http:
    st.subheader("HTTP Events (Recent)")
    http_events = [e for e in events if e.get("service") == "http"][:10]
    if http_events:
        for e in http_events:
            with st.container():
                st.text(
                    f"{e.get('timestamp', '')} | "
                    f"{e.get('source_ip', 'unknown')} | "
                    f"{e.get('method', '')} {e.get('path', '')} | "
                    f"{e.get('classification', 'generic_request')}"
                )
    else:
        st.info("No HTTP events.")

# -------------------------------------------------------------------------
# ALERTS
# -------------------------------------------------------------------------

st.header("Alerts")

if alerts:
    alert_rows = []
    for a in sorted(alerts, key=lambda x: x.get("first_attempt", ""), reverse=True):
        alert_rows.append({
            "Time": a.get("first_attempt", ""),
            "Rule": a.get("rule_id", ""),
            "Type": a.get("alert_type", ""),
            "Severity": a.get("severity", ""),
            "Source IPs": ", ".join(a.get("source_ips", [])),
            "Usernames": ", ".join(a.get("targeted_usernames", [])),
            "Attempts": a.get("attempt_count", 0),
        })

    import pandas as pd

    df_alerts = pd.DataFrame(alert_rows)
    st.dataframe(df_alerts, use_container_width=True, hide_index=True)
else:
    st.info("No alerts in the selected time range.")

# -------------------------------------------------------------------------
# INCIDENTS
# -------------------------------------------------------------------------

st.header("Incidents")

if incidents:
    incident_rows = []
    for i in sorted(incidents, key=lambda x: x.get("first_attempt", ""), reverse=True):
        incident_rows.append({
            "Time": i.get("first_attempt", ""),
            "Type": i.get("incident_type", ""),
            "Severity": i.get("severity", ""),
            "Alerts": i.get("alert_count", 0),
            "Rules": ", ".join(i.get("detection_rules", [])),
            "Source IPs": ", ".join(i.get("source_ips", [])),
            "Usernames": ", ".join(i.get("targeted_usernames", [])),
            "Events": i.get("authentication_attempt_count", 0),
            "Duration (s)": i.get("duration_seconds", 0),
        })

    import pandas as pd

    df_incidents = pd.DataFrame(incident_rows)
    st.dataframe(df_incidents, use_container_width=True, hide_index=True)

    # Incident detail view
    st.subheader("Incident Detail")
    incident_ids = [i.get("incident_id", "") for i in incidents]
    selected_id = st.selectbox("Select incident", incident_ids)
    if selected_id:
        incident = db.get_incident(selected_id, db_file=db_file)
        if incident:
            st.json(incident)
else:
    st.info("No incidents in the selected time range.")

# -------------------------------------------------------------------------
# SOURCE INTELLIGENCE
# -------------------------------------------------------------------------

st.header("Source Intelligence")

try:
    enrichment_records = db.query_enrichment(limit=100, db_file=db_file)
except Exception:
    enrichment_records = []

if enrichment_records:
    import pandas as pd

    enrichment_rows = []
    for r in enrichment_records:
        data = r.get("data", {})
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except (json.JSONDecodeError, TypeError):
                data = {}
        enrichment_rows.append({
            "IP": r.get("ip", ""),
            "Source": r.get("source", ""),
            "Looked Up": r.get("looked_up_at", ""),
            "Country": data.get("country", "") if isinstance(data, dict) else "",
            "City": data.get("city", "") if isinstance(data, dict) else "",
            "Organisation": data.get("organisation", "") if isinstance(data, dict) else "",
        })

    df_enrichment = pd.DataFrame(enrichment_rows)
    st.dataframe(df_enrichment, use_container_width=True, hide_index=True)
else:
    st.info("No IP enrichment data. Enrichment is optional and failure-tolerant.")

# -------------------------------------------------------------------------
# EXPORT
# -------------------------------------------------------------------------

st.header("Export")

st.caption("Export filtered data as JSON.")

export_option = st.selectbox(
    "Export",
    ["Events", "Alerts", "Incidents"],
)

if export_option == "Events":
    export_data = events
elif export_option == "Alerts":
    export_data = alerts
else:
    export_data = incidents

if export_data:
    export_json = json.dumps(export_data, indent=2, default=str)
    st.download_button(
        label=f"Download {export_option} as JSON",
        data=export_json,
        file_name=f"sentineltrap_{export_option.lower()}.json",
        mime="application/json",
    )
else:
    st.info(f"No {export_option.lower()} to export.")

# -------------------------------------------------------------------------
# FOOTER
# -------------------------------------------------------------------------

st.divider()
st.caption(
    "SentinelTrap — Defensive cybersecurity honeypot and threat-monitoring "
    "project. Read-only dashboard. Data sourced from SQLite persistence layer."
)