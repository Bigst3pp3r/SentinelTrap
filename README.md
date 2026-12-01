# SentinelTrap

A modular SSH honeypot and threat-monitoring system for detecting and analyzing unauthorized access attempts. Built as a defensive cybersecurity portfolio project.

## Overview

SentinelTrap captures SSH authentication attempts, detects suspicious patterns (brute force, enumeration, distributed attacks), correlates related alerts into incidents, and presents findings through structured logs. All connections are rejected — no access is ever granted.

## Architecture

```
SSH Honeypot (Paramiko)     HTTP Honeypot (FastAPI)
         |                          |
         +------------+-------------+
                      |
               Event Collection
                      |
                 Normalization
                      |
               Detection Engine
                      |
          Alert Deduplication → Incident Correlation
                      |
             Data Persistence (JSONL)
                      |
            Monitoring Dashboard (planned)
```

## Features

### Implemented
- **SSH Honeypot** (`honeypots/ssh/server.py`) — Listens on `127.0.0.1:2222`, rejects all auth attempts, logs connections/events as JSONL, persists its host key to `keys/ssh_host_key` so the server fingerprint stays stable across restarts
- **HTTP Honeypot** (`honeypots/http/server.py`) — Listens on `127.0.0.1:8080`, decoy routes + catch-all handler, classifies suspicious requests (admin panels, sensitive files, scanners, shells, path traversal, XSS, SQLi), request size limiting
- **Detection Rules** (`core/detector.py`):
  - SSH-001: Rapid brute force (≥5 attempts/60s)
  - SSH-002: Slow brute force (≥10 attempts/15min)
  - SSH-003: Username enumeration (≥5 distinct usernames/15min)
  - SSH-004: Distributed brute force (≥5 IPs targeting one username/15min)
- **Alert Deduplication** — Stable SHA-256 fingerprints prevent duplicate alerts
- **Incident Correlation** — Union-find grouping by shared events or source IP + time window
- **Incident Lifecycle** — Create/update with preserved `created_at`, stable incident IDs
- **SQLite Persistence** (`database/db.py`) — Schema with referential integrity, idempotent inserts (dedup enforced by UNIQUE keys), incident upsert preserving `created_at`, traceability link tables, dashboard summary queries
- **Historical Reconciliation** — Match reconstructed incidents to existing records by ID or shared event IDs
- **Event Normalization** (`core/normalizer.py`) — Canonical schema, timezone-aware UTC timestamps, source-event ID preservation, malformed-record tolerance
- **Test Suite** — 35 unit tests covering detection, correlation, persistence, reconciliation, and normalization

### Planned (per build plan)
- Wiring honeypots/detector to persist to SQLite (JSONL as export)
- IP intelligence enrichment
- Streamlit monitoring dashboard
- Docker deployment
- Full documentation
- IP intelligence enrichment
- Streamlit monitoring dashboard
- Docker deployment
- Full documentation

## Quick Start

```bash
# Clone and setup
git clone <repo>
cd SentinelTrap
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt

# Run SSH honeypot (localhost only)
python -m honeypots.ssh.server

# Run HTTP honeypot (localhost only, in another terminal)
python -m honeypots.http.server

# In another terminal, run detector
python core/detector.py
```

## Project Structure

```
SentinelTrap/
├── honeypots/
│   ├── ssh/server.py          # Paramiko SSH honeypot
│   └── http/server.py         # FastAPI HTTP honeypot
├── core/
│   ├── normalizer.py          # Canonical event normalisation
│   └── detector.py            # Detection + correlation engine
├── database/
│   ├── schema.sql             # SQLite schema (events, alerts, incidents)
│   ├── db.py                  # Persistence layer (insert/query)
│   └── sentineltrap.db        # SQLite database (gitignored)
├── dashboard/                 # Streamlit dashboard (planned)
├── keys/
│   └── ssh_host_key           # Persistent SSH host key (gitignored)
├── logs/
│   ├── ssh_events.jsonl       # Raw authentication events
│   ├── ssh_alerts.jsonl       # Deduplicated alerts
│   ├── ssh_incidents.jsonl    # Correlated incidents
│   └── http_events.jsonl      # HTTP request events
├── tests/
│   ├── test_detector.py       # Detection/correlation unit tests
│   ├── test_normalizer.py     # Normalization unit tests
│   └── test_database.py       # SQLite persistence unit tests
├── LICENSE
├── requirements.txt
├── SentinelTrap_Build_Plan.md # Full project plan (12 phases)
└── .gitignore
```

## Detection Rules

| Rule ID | Name | Threshold | Window |
|---------|------|-----------|--------|
| SSH-001 | Rapid Brute Force | 5 attempts | 60 seconds |
| SSH-002 | Slow Brute Force | 10 attempts | 15 minutes |
| SSH-003 | Username Enumeration | 5 distinct usernames | 15 minutes |
| SSH-004 | Distributed Brute Force | 5 distinct IPs → 1 username | 15 minutes |

## Event Schema (JSONL)

### SSH Authentication Event
```json
{
  "event_type": "authentication_attempt",
  "session_id": "uuid",
  "source_ip": "192.0.2.10",
  "username": "root",
  "password_sha256": "...",
  "attempt_number": 1,
  "result": "rejected",
  "timestamp": "2026-11-19T05:01:51.380140+00:00"
}
```

### HTTP Request Event
```json
{
  "event_type": "http_sqli_probe",
  "source_ip": "192.0.2.10",
  "method": "GET",
  "path": "/",
  "query_params": {"id": "1' OR 1=1--"},
  "headers": {"user-agent": "curl/7.68.0"},
  "user_agent": "curl/7.68.0",
  "status_code": 200,
  "response_size": "67",
  "duration_seconds": 0.001,
  "body_size": 0,
  "body_preview": "",
  "is_suspicious": true,
  "classification": "sqli_probe",
  "event_id": "uuid",
  "timestamp": "2026-11-30T17:24:40.272389+00:00"
}
```

## HTTP Request Classifications

| Classification | Description | Example |
|----------------|-------------|---------|
| `sensitive_file_request` | Requests for config/secrets files | `/.env`, `/config.json`, `/.git/config` |
| `admin_panel_probe` | Common admin panel paths | `/admin`, `/phpmyadmin`, `/wp-admin` |
| `scanner_probe` | Scanner/reconnaissance paths | `/robots.txt`, `/.git`, `/api/v1` |
| `shell_probe` | Web shell backdoor paths | `/shell`, `/c99`, `/wso` |
| `path_traversal_attempt` | Directory traversal sequences | `../../etc/passwd`, `%2e%2e%2f` |
| `xss_probe` | Cross-site scripting payloads | `<script>alert(1)</script>` |
| `sqli_probe` | SQL injection payloads | `' OR 1=1--`, `union select` |
| `state_changing_request` | POST/PUT/PATCH/DELETE requests | Form submissions, API mutations |
| `generic_request` | Benign/unknown requests | `/`, `/health`, `/login` (GET) |

## Safety

- **Bind to localhost only** during development (`127.0.0.1:2222`)
- No credentials stored in plaintext — passwords hashed with SHA-256
- All auth attempts rejected; no shell access granted
- Review firewall rules and isolation before any public exposure
- See `SentinelTrap_Build_Plan.md` §9 for full security principles

## Testing

```bash
python -m pytest tests/ -v
# 55 tests: detection rules, deduplication, correlation, lifecycle,
# reconciliation, normalization, and database persistence
```

## License

MIT — See LICENSE file (to be added).

## Status

Active development. Phases 1–7 complete (honeypots, detection,
correlation, normalization, SQLite persistence). Next: wiring services
into SQLite, then IP enrichment (Phase 8).
See `SentinelTrap_Build_Plan.md` for detailed roadmap and current checkpoint.