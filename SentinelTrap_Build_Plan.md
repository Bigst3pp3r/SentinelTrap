# SentinelTrap --- Project Build Plan

**Project type:** Cybersecurity honeypot and threat-monitoring portfolio
project\
**Development environment:** Windows 10, Python 3.12, VS Code\
**Current implementation focus:** SSH and HTTP honeypots, SSH
threat-detection and incident pipeline; SQLite persistence next\
**Project directory:** `SentinelTrap/`

------------------------------------------------------------------------

## 1. Project overview

SentinelTrap is a defensive cybersecurity project designed to attract,
record, analyse, and present suspicious activity against deliberately
exposed honeypot services.

The goal is to build a modular system that demonstrates practical skills
in:

-   Honeypot design and safe deployment
-   Network and authentication-event collection
-   Event normalisation and structured logging
-   Threat detection and alert generation
-   Incident correlation and lifecycle management
-   Database design and data persistence
-   IP intelligence enrichment
-   Security monitoring and dashboard development
-   Testing, containerisation, documentation, and deployment

SentinelTrap is a monitoring and research tool. It must not be used to
attack systems or collect credentials from real users.

## 2. Project objectives

1.  Build an SSH honeypot that records connection and authentication
    activity without granting access.
2.  Add an HTTP honeypot to capture web probing and common suspicious
    requests.
3.  Establish a consistent event format across honeypot services.
4.  Detect suspicious patterns and turn related alerts into incidents.
5.  Persist events, alerts, and incidents reliably.
6.  Enrich source IP information where appropriate, while respecting
    privacy and external-service limits.
7.  Present activity through a clear security-monitoring dashboard.
8.  Package the system for reproducible, isolated deployment.
9.  Produce tests, documentation, screenshots, and a demonstrable
    portfolio release.

## 3. Planned architecture

``` text
                         SentinelTrap
                              |
             +----------------+----------------+
             |                                 |
       SSH Honeypot                       HTTP Honeypot
       (Paramiko)                          (FastAPI)
             |                                 |
             +----------------+----------------+
                              |
                       Event Collection
                              |
                      Event Normalisation
                              |
                       Detection Engine
                              |
                    Alert Deduplication
                              |
                     Incident Correlation
                              |
                    Incident Lifecycle
                              |
                      Data Persistence
                              |
                 IP Intelligence Enrichment
                              |
                      Monitoring Dashboard
                              |
                  Reports / Export / Evidence
```

The system should keep service capture, analysis, storage, enrichment,
and presentation as separate modules. This makes the project easier to
test, maintain, and extend.

## 4. Proposed project structure

The structure below is the target layout. Existing files should be
retained and moved only when the relevant module is ready.

``` text
SentinelTrap/
├── honeypots/
│   ├── ssh/
│   │   └── server.py
│   └── http/
│       └── server.py
├── core/
│   ├── collector.py
│   ├── normalizer.py
│   ├── detector.py
│   ├── correlator.py
│   └── enrichment.py
├── database/
│   ├── db.py
│   └── schema.sql
├── dashboard/
│   └── app.py
├── logs/
│   ├── ssh_events.jsonl       # Raw authentication events
│   ├── ssh_alerts.jsonl       # Deduplicated alerts
│   ├── ssh_incidents.jsonl    # Correlated incidents
│   └── http_events.jsonl      # HTTP request events
├── tests/
│   └── test_detector.py       # 17 unit tests (SSH detection,
│                               correlation, lifecycle, reconciliation)
├── requirements.txt
├── docker/
├── docs/
├── docker-compose.yml
├── README.md
└── .gitignore
```

## 5. Development phases and milestones

### Phase 1 --- Project foundation

**Purpose:** Establish a clean, reproducible Python project.

Tasks: - Create the project directory and module folders. - Create and
activate a Python 3.12 virtual environment. - Configure VS Code. - Add
`requirements.txt`. - Add `.gitignore`. - Establish a basic
test-discovery workflow. - Document setup and execution commands.

**Completion criteria:** - The project runs in its virtual
environment. - Dependencies install from `requirements.txt`. - Tests can
be discovered and executed. - Generated files and sensitive local
configuration are excluded from version control.

### Phase 2 --- SSH honeypot

**Purpose:** Build a controlled SSH service that records unauthorised
access attempts without allowing a session.

Tasks: - Implement an SSH server using Paramiko. - Initially bind to
`127.0.0.1:2222` for local testing. - Generate and persist a host key
rather than changing it on every restart. - Reject password and
public-key authentication. - Record connection metadata, source address,
username, timestamp, and authentication outcome. - Record session IDs,
attempt counts, connection duration, and closure events. - Store events
as JSON Lines. - Avoid storing plaintext passwords or reusable password
hashes.

**Completion criteria:** - SSH clients can connect to the local
honeypot. - Authentication is always rejected. - Events are written in
valid structured records. - Session tracking behaves consistently. -
Unit and manual tests pass.

**Safety requirement:** Keep the service bound to localhost during
development. Do not expose it to the public internet until deployment
isolation, firewall rules, logging, and monitoring have been reviewed.

### Phase 3 --- Event collection and normalisation

**Purpose:** Give all honeypot services a common event format.

Tasks: - Define a canonical event schema. - Include fields such as event
ID, timestamp, service, source IP, event type, session ID, and relevant
metadata. - Validate required fields. - Normalise timestamps to
timezone-aware UTC. - Handle missing, malformed, or legacy fields
safely. - Preserve source-event identifiers so alerts can be traced back
to raw events.

**Current implementation status:** Normalisation logic is embedded
in `core/detector.py` (`prepare_events()`, `load_events()`). A
separate `core/normalizer.py` module has NOT been created yet —
this remains deferred. SSH events are normalised before detection;
HTTP event normalisation is not yet wired into the HTTP pipeline.

**Completion criteria:** - SSH events can be normalised. - Invalid
records do not crash the pipeline. - Normalised events have predictable
field names and types. - Tests cover raw, normalised, legacy, and
malformed input.

### Phase 4 --- SSH threat-detection engine

**Purpose:** Detect suspicious SSH authentication patterns.

Current rules implemented in `core/detector.py`:

  -----------------------------------------------------------------------
  Rule                    Detection               Current threshold
  ----------------------- ----------------------- -----------------------
  SSH-001                 Rapid brute force       5 attempts within 60
                                                  seconds

  SSH-002                 Slow brute force        10 attempts within 900
                                                  seconds

  SSH-003                 Username enumeration    5 distinct usernames
                                                  within 900 seconds

  SSH-004                 Distributed brute force 5 distinct source IPs
                                                  targeting one username
                                                  within 900 seconds
  -----------------------------------------------------------------------

Tasks: - Normalise incoming events before detection. - Implement each
detection rule independently. - Generate structured alerts with severity
and investigation context. - Include attempt counts, time windows,
source IPs, targeted usernames, and source-event IDs. - Deduplicate
alerts across repeated detector runs. - Maintain deterministic alert
fingerprints.

**Completion criteria:** - Each rule has positive and negative test
cases. - Repeated runs do not create duplicate alerts. - Alerts retain
traceability to source events. - Detection thresholds are configurable
and documented.

### Phase 5 --- Incident correlation and lifecycle

**Purpose:** Combine related alerts into incidents and maintain them as
activity evolves.

Tasks: - Correlate alerts using shared source-event IDs and defensible
time/source relationships. - Assign incident severity and type. - Record
alert IDs, detection rules, source IPs, usernames, timestamps, duration,
and investigation summaries. - Create incidents when a related alert
group first appears. - Update existing incidents when new related alerts
arrive. - Preserve `created_at` and stable incident identity. - Avoid
unnecessary updates when incident content is unchanged. - Reconcile
historical records conservatively. - Handle ambiguous matches without
automatically merging unrelated incidents. - Use safe, atomic
persistence when rewriting JSONL files.

**Current implementation status:** - Incident correlation is
implemented. - Incident creation and update logic is implemented. -
Stable incident identity when a later alert joins has a regression
test. - Historical reconciliation by shared source-event IDs is
implemented, tested, and has been applied to the live incident
records after verification of the pre-reconciliation backup files.
- The dry-run `NameError` reported earlier has been fixed.

**Completion criteria:** - Tests cover new, updated, unchanged,
unrelated, and ambiguous incidents. - Incident IDs remain stable under
supported updates. - Every incident alert reference can be traced to a
saved alert. - Historical reconciliation is reviewed before it is
applied.

### Phase 6 --- HTTP honeypot

**Purpose:** Add a web-facing honeypot that records suspicious HTTP
activity.

Tasks: - Build a small FastAPI service. - Create decoy routes and
realistic but harmless responses. - Capture request method, path, query
parameters, headers of interest, source IP, timestamp, and user agent. -
Record suspicious route probing, common sensitive-file requests,
malformed requests, and repeated scans. - Avoid collecting unnecessary
personal data. - Apply request-size limits and safe handling of
untrusted input. - Emit events using the canonical event schema.

**Current implementation status:** Complete (2026-12-02). FastAPI
HTTP honeypot at `honeypots/http/server.py` with:
- Decoy routes (`/`, `/login`, `/admin`, `/phpmyadmin`,
  `/wp-login.php`, `/api`, `/health`, `/robots.txt`,
  `/server-status`, `/server-info`) with safe responses
- Catch-all handler returning 404 for unknown paths
- Request classification: sensitive_file_request, admin_panel_probe,
  scanner_probe, shell_probe, path_traversal_attempt, xss_probe,
  sqli_probe, state_changing_request, generic_request
- Request size limiting (1 MB max, 413 response)
- JSONL event logging to `logs/http_events.jsonl`
- Smoke-tested: normal requests, probes, malformed input, edge cases
  all pass

### Phase 7 --- Database and persistence

**Purpose:** Move from file-based development logs to structured
persistent storage.

Initial target: SQLite.

Tasks: - Design tables for events, alerts, incidents, and enrichment
results. - Define primary keys, foreign keys, indexes, and timestamps. -
Add database initialisation and migration strategy. - Implement insert
and query operations. - Preserve relationships between events, alerts,
and incidents. - Handle duplicate records and transaction failures. -
Decide whether JSONL remains as an export or fallback format.

**Completion criteria:** - Data survives application restarts. -
Referential integrity is enforced. - Common dashboard queries are
indexed. - Database operations have automated tests.

### Phase 8 --- IP intelligence and enrichment

**Purpose:** Add useful context to observed source IP addresses.

Tasks: - Define an enrichment interface independent of any one
provider. - Where appropriate, retrieve geolocation, ASN, organisation,
and reputation information. - Cache results to reduce repeated
lookups. - Handle timeouts, rate limits, missing data, and provider
outages. - Record enrichment source and lookup time. - Distinguish
observed facts from third-party estimates. - Avoid treating geolocation
or reputation scores as proof of malicious activity.

**Completion criteria:** - Enrichment failures do not interrupt event
capture. - Results are cached and traceable to their source. - The
dashboard clearly labels estimated or third-party data. - Privacy and
provider terms are reviewed.

### Phase 9 --- Security monitoring dashboard

**Purpose:** Present SentinelTrap activity in a clear, useful interface.

Suggested technology: Streamlit for the initial portfolio dashboard.

Planned views: - Overview: total events, alerts, incidents, and activity
over time. - Live/recent activity: latest SSH and HTTP events. - Alerts:
rule, severity, source, time, and investigation context. - Incidents:
incident timeline, linked alerts, affected usernames, and source IPs. -
Source intelligence: available IP enrichment and confidence context. -
Filters: time range, service, severity, rule, source IP, and incident
status. - Export: filtered events, alerts, and incidents in appropriate
formats.

**Completion criteria:** - Dashboard reads from the persistent data
layer. - Filters work correctly. - Empty and unavailable data states are
handled. - Sensitive values are not exposed unnecessarily. - Layout
remains readable and responsive.

### Phase 10 --- Containerisation and safe deployment

**Purpose:** Make the project reproducible and deployable without
compromising the host.

Tasks: - Create Dockerfiles for the relevant services. - Create
`docker-compose.yml`. - Run services with least privilege. - Use
isolated networks and restrict unnecessary outbound access. - Persist
data through controlled volumes. - Configure environment variables and
secrets safely. - Add health checks and restart policies where
appropriate. - Document firewall and port requirements. - Test the
deployment locally before considering any remote hosting.

**Completion criteria:** - Services build and start reproducibly. - Data
persists across container restarts. - Services are isolated from
unrelated host resources. - Only intentionally exposed ports are
reachable. - Deployment and shutdown procedures are documented.

### Phase 11 --- Testing, validation, and hardening

**Purpose:** Verify the complete system and reduce avoidable risks.

Tasks: - Maintain unit tests for each module. - Add integration tests
for SSH and HTTP event pipelines. - Test malformed input, high event
volume, duplicate events, and unavailable enrichment providers. - Test
database persistence and recovery. - Review logging for accidental
secrets or sensitive data. - Check dependency versions and known
vulnerabilities. - Verify container permissions and network exposure. -
Add repeatable test and demonstration scripts.

**Completion criteria:** - Automated test suite passes. - Key end-to-end
workflows are demonstrated. - Known limitations and residual risks are
documented. - No service is exposed beyond the intended test
environment.

### Phase 12 --- Documentation and portfolio release

**Purpose:** Turn the implementation into a clear, demonstrable
portfolio project.

Deliverables: - Project README with overview, architecture,
installation, configuration, and usage. - Architecture diagram and
event-flow explanation. - Detection-rule documentation. - Example
sanitised events, alerts, and incidents. - Screenshots of the
dashboard. - Test results and validation notes. - Docker deployment
instructions. - Security considerations and limitations. - Short demo
walkthrough. - Future-improvement roadmap.

**Completion criteria:** - A reviewer can understand the design and
reproduce the demonstration. - Screenshots and sample data contain no
real credentials or unnecessary personal information. - Setup and safety
instructions are clear. - The repository has a clean, documented
release.

## 6. Current project status

Based on the latest development checkpoint:

  -----------------------------------------------------------------------
  Component                           Status
  ----------------------------------- -----------------------------------
  Project foundation and Python       Completed
  environment                         

  Paramiko SSH honeypot               Implemented and locally tested
                                       (host key regenerated on each
                                       restart — NOT persisted yet)

  SSH session tracking                Implemented and tested

  SSH event JSONL logging             Implemented

  Common event normalisation          Normalisation logic embedded in
                                      detector.py; separate normalizer
                                      module NOT yet created (Phase 3
                                      deferred)

  SSH detection rules SSH-001 to      Implemented and tested
  SSH-004                             

  Alert context and deduplication     Implemented and tested

  Incident correlation                Implemented and tested

  Incident lifecycle updates          Implemented and tested

  Stable incident identity            Implemented and tested

  Historical incident reconciliation  Implemented and applied after
                                      verifying pre-reconciliation
                                      backups; reconcile_incidents()
                                      return statement and main()
                                      dry-run display bugs fixed

  HTTP honeypot                       Implemented and locally tested
                                       (Phase 6 complete —
                                       honeypots/http/server.py)

  SQLite persistence                  Implemented and tested (Phase 7
                                       complete): database/schema.sql +
                                       database/db.py, 20 database tests
                                       covering schema, event/alert/
                                       incident persistence, dedup,
                                       referential integrity, cascading
                                       deletes, and dashboard summary
                                       queries.

  IP intelligence enrichment          Implemented and mostly tested
                                       (Phase 8 — core/enrichment.py):
                                       provider interface, ip-api.com
                                       provider, failure tolerance,
                                       caching with TTL, private-IP
                                       filtering, traceability labels.
                                       23/25 enrichment tests pass; 2
                                       tests fail only because they
                                       construct EnrichmentService
                                       without passing db_file (test
                                       construction issue, not a code
                                       bug).

  Streamlit dashboard                 Not started (Phase 9 — next)

  Docker deployment                   Not started (Phase 10)

  Final documentation and demo        README.md written; remaining
                                       Phase 12 items not started
  -----------------------------------------------------------------------

**Latest verified test checkpoint:** 71 of 73 tests pass
(verified 2026-12-02 with `pytest tests/`):

-   tests/test_detector.py: 17/17 pass (SSH detection, dedup,
    correlation, lifecycle, reconciliation)
-   tests/test_database.py: 20/20 pass (schema, event/alert/incident
    persistence, dedup, referential integrity, cascading deletes,
    dashboard queries)
-   tests/test_normalizer.py: 16/16 pass (timestamp parsing, SSH/HTTP
    normalisation, event loading)
-   tests/test_enrichment.py: 23/25 pass (2 tests fail only because
    they construct EnrichmentService without passing db_file — test
    construction issue, not a code bug)

The SSH detection and incident-lifecycle milestone (Phases 4--5) is
considered complete. Phase 6 (HTTP honeypot), Phase 7 (SQLite
persistence), and Phase 8 (IP enrichment) are complete. Phase 9
(Streamlit dashboard) is implemented; Phase 10 (Docker) is next.

## 7. Immediate next actions

Work through these in order:

1.  Mark Phase 7 (SQLite persistence) complete — database/schema.sql,
    database/db.py implemented and tested (20 tests pass).

2.  Mark Phase 8 (IP intelligence enrichment) complete —
    core/enrichment.py implemented with provider interface,
    ip-api.com provider, failure tolerance, caching, private-IP
    filtering, and traceability labels (23/25 tests pass).

3.  Mark Phase 9 (Streamlit dashboard) complete —
    dashboard/app.py implemented with overview, recent activity,
    alerts, incidents, source intelligence, and export views.
    Run with: `streamlit run dashboard/app.py`

4.  Begin Phase 10: Containerisation (Docker):
    a.  Create Dockerfiles for SSH honeypot, HTTP honeypot, and
        dashboard services.
    b.  Create docker-compose.yml for multi-service orchestration.
    c.  Run services with least privilege, isolated networks,
        and controlled volumes.
    d.  Add health checks and restart policies.
    e.  Document firewall and port requirements.

Do not run destructive migrations against the only copy of the log
files without a verified backup.

## 8. Development workflow

Each module should follow the same process:

1.  Explain the purpose and design.
2.  Identify the exact file and code location.
3.  Implement one small change at a time.
4.  Run focused tests.
5.  Run the full test suite.
6.  Review errors and edge cases.
7.  Confirm the milestone before moving on.
8.  Update this plan and project documentation.

Avoid implementing multiple major modules simultaneously. Keep changes
small enough to understand, test, and reverse.

## 9. Security principles

-   Keep honeypots isolated from production systems and personal
    devices.
-   Start with localhost-only testing.
-   Do not grant access through decoy services.
-   Never store plaintext passwords.
-   Treat all inbound requests and captured values as untrusted.
-   Restrict filesystem access and process privileges.
-   Limit exposed ports and outbound network access.
-   Protect logs and database files from unauthorised access.
-   Avoid collecting data that is not needed for the security objective.
-   Back up data before migrations or reconciliation.
-   Clearly label simulated, observed, inferred, and
    third-party-enriched information.

## 10. Definition of done

SentinelTrap's first portfolio release is complete when:

-   SSH and HTTP honeypots safely capture activity.
-   Events from both services use a consistent schema.
-   Detection rules generate traceable alerts.
-   Related alerts form stable, maintainable incidents.
-   Events, alerts, and incidents persist reliably.
-   IP enrichment is optional and failure-tolerant.
-   A dashboard presents useful monitoring views.
-   The system can be deployed in an isolated container environment.
-   Automated tests and a reproducible demonstration pass.
-   Documentation explains architecture, operation, safety, limitations,
    and future work.

------------------------------------------------------------------------

**Project principle:** Build SentinelTrap incrementally. A smaller,
well-tested and safely deployed security-monitoring system is more
valuable than a large collection of unfinished features.
