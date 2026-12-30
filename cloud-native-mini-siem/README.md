# Cloud-native mini SIEM

**Offline reference implementation | SQL analytics | Data-pipeline reliability**

A small, inspectable analytics pipeline that converts heterogeneous mock cloud logs into a shared event schema, then correlates control-plane and data-plane signals with explicit SQL. The result is an explainable alert snapshot and a static, self-contained dashboard. The implementation is original, AI-assisted and synthetic: records, identities, tenants, resources, activity and results are entirely fictional. It contains no live endpoints, credentials, employer data, deployment or claimed production outcomes.

## Run

Python 3.10+ using its standard library. The linked SQLite engine must support window functions and JSON SQL functions (modern SQLite 3.38+ generally includes them). The CLI checks JSON function availability. No packages, network, API tokens or cloud services are required.

From this folder:

```bash
python mini_siem.py
python mini_siem.py --json
python mini_siem.py --report dashboard.html
python -m unittest discover -v
```

Open the included [example-dashboard.html](example-dashboard.html) locally to view an offline, Grafana-style report. It contains no scripts, external fonts, images or data fetches. The example CLI run:

```text
Synthetic mini SIEM | events=27 | alerts=3
Batch received=28 inserted=27 duplicates=1
SQL-001 HIGH demo-tenant-alpha demo-admin-one
  identity/I01 @ 2026-09-12T13:00:00Z -> control/C01 @ 2026-09-12T13:02:00Z
SQL-002 HIGH demo-tenant-alpha demo-container-one
  control/C08 @ 2026-09-12T14:00:00Z -> storage/S03 @ 2026-09-12T14:05:00Z
SQL-003 MEDIUM demo-tenant-alpha demo-service-one
  control/C11 @ 2026-09-12T15:00:00Z -> gateway/G02 @ 2026-09-12T15:04:00Z
```

SQLite defaults to an in-memory database. To observe persistence and replay behaviour, use a new scratch directory and pass a fresh local database path:

```bash
python mini_siem.py --db scratch-demo.sqlite --report dashboard.html
python mini_siem.py --db scratch-demo.sqlite --report dashboard.html
```

The second run on the same dataset returns **0 inserted and 28 duplicate records**, the same 27 normalized events and unchanged alert IDs. A changed payload for an existing source/event ID stops the entire batch; this is a conflict requiring investigation, not a silently updated record.

## Architecture

```text
Fictional source exports
  identity | control | storage | gateway   (JSONL files)
      └──> complete-bundle and per-record validation
             └──> SQLite ingestion transaction
                    ├── raw_events: immutable-by-application source key + SHA-256 fingerprint
                    └── events: normalization.sql / common analytics schema
                           ├── indexed SQL correlation queries
                           ├── repeatable alert snapshot with evidence references
                           └── JSON output / local dashboard
```

### Reliability design

| Concern | Implemented behaviour |
| --- | --- |
| Source coverage | All four named local JSONL files must exist and contain at least one record; missing or empty source fails closed. |
| Contract | Exact per-source field sets, bounded printable strings, allowed event types/outcomes, fictional tenant names, and documentation-only client IPs. Duplicate JSON keys are rejected. |
| Time | Explicit timezone required; event time becomes integer UTC microseconds, preserving fractional precision and avoiding rounded SQL datetime calculations. Original timestamp and payload remain in the database. |
| Idempotency | Identity is composite source/event ID; a canonical JSON fingerprint is used alongside the payload to detect changed replays. Formatting/key order changes do not affect the canonical fingerprint. |
| Atomicity | Input batch validated before opening the DB; BEGIN IMMEDIATE and a single transaction preserve insert/normalization consistency. Conflicting replays roll back newly inserted rows from the same batch. |
| Alert identity | Each rule produces at most one lead for each qualifying anchor (first matching companion by event time and event ID). Stable alert IDs are based on the rule, tenant and anchor source/ID. |
| Isolation | Every correlation join uses the tenant and specific target/actor; same-second ties are not inferred causal. |
| Reporting | HTML output escapes event content. Static local reports are written via a temporary file and atomic rename. Exit 2 signals failed validation or processing. |

This is batch analytics, not a live distributed SIEM. A replay may change the selected companion when earlier evidence arrives or remove a lead after a correcting state event. The anchor ID stays stable, and a production dispatch layer would need revision-aware notifications or an alert lifecycle store. The local SHA fingerprint supports duplicate comparison; it is **not** an authenticity guarantee or cryptographic chain of custody. Conservative source coverage checks are for this fixture; production feeds can legitimately have no activity and need explicit delivery manifests or heartbeats, not event counts alone. Current implementation assumes one offline operator; no multi-writer or fault-injection/cloud load validation has been performed.

### Normalized fields

| Field | Meaning |
| --- | --- |
| source, event_id | Source-scoped key; join to raw payload for traceability |
| time_us | UTC event microseconds (original offset retained in raw row) |
| tenant | Scoping boundary |
| event_type | Canonical event action selected from source-specific action vocabulary |
| actor, target | Observed initiating actor and acted-upon resource or subject |
| state | Role/configuration state where relevant |
| outcome | Success or denial, with gateway permit decisions normalized |
| client_ip | Present for mock storage/gateway sources |

See [schema.sql](sql/schema.sql) and [normalize.sql](sql/normalize.sql) for actual DDL and transformations, not only conceptual diagrams. The 28-record fixture contains a repeated event, a timezone variation, ordered and out-of-order source events, successful and denied events, different tenant records, reversible state changes, and benign activity.

## SQL analytics and SOC review

Each query is separate, executable SQLite SQL using indexed joins, tenant boundaries, event-time windows, and a window function to select one matching evidence event. Times at the upper limit are included; identical timestamps do not establish order. A successful reversal at a tied timestamp conservatively suppresses the correlation.

| Query | Signal | Window / guard | Analyst judgement |
| --- | --- | --- | --- |
| [SQL-001](sql/detect_role_use.sql) | Administrative role granted to a subject, then a successful administrative operation recorded under that subject | Same tenant; within 30 min, no successful role revocation in between | Verify approved access request, purpose, identity/session and change authorization; legitimate changes can match. |
| [SQL-002](sql/detect_public_read.sql) | Storage configured public, then recorded successful read by anonymous accessor | Same tenant/container; within 15 min, no successful private configuration in between | Confirm whether public access is intended, object classification, authorization, and what evidence records support. This is not proof of data disclosure. |
| [SQL-003](sql/detect_audit_gap.sql) | Audit configuration disabled, then allowed gateway request | Same tenant/service; within 20 min, no successful enable in between | Confirm maintenance, effective config/coverage, and alternate telemetry. This is a visibility risk, not proof of missing logs. |

A source event records an observed action; its result cannot independently establish intent. Revocations and restores before matching activity suppress a potential alert. Denied state changes do not alter inferred state. The fixture contains benign events excluded by these guards; cross-tenant matches or matching solely on time are intentionally disallowed. These simplified correlations do not reconstruct effective IAM policies, storage ACLs, authentication sessions or full audit state. Repeated grants or repeated configurations can generate multiple anchor leads; production triage would need tuning and incident grouping based on actual volumes.

## Illustrative cloud translation — not deployed

The prototype's functions could correspond to cloud components, but there are no provider SDKs, resources, account permissions or deployment templates here. The design below is conceptual and intentionally uses generic components.

| Local example | Illustrative cloud equivalent | Deployment/control evidence before go-live |
| --- | --- | --- |
| Four export files | Approved organization/cloud event exporters: identity/audit, service management, data-plane and gateway access records | Confirm enabled sources/resource scope, record dictionary, delivery path, retention and access permissions. |
| Validation + raw table | Controlled collector, schema registry and append-only landing storage; quarantine malformed/conflicting records | Demonstrate approved least-privilege write, encrypted storage/transport, retention, replay and rejected-event monitoring. |
| Ingestion transaction | Queue delivery with checkpoints and transactional/idempotent warehouse writes | Test duplicate messages, out-of-order delivery, source gaps, backfill, rollback, retry and recovery. |
| Normalization SQL | Scheduled or streaming transformation to a partitioned analytics table | Review timestamp semantics, source adapters, schema migration and data privacy; reconcile input/output counts. |
| Correlation SQL | Scheduled warehouse analytics over overlapping windows with durable alert evidence keys | Use synthetic replay plus authorized labeled telemetry, version control, peer approval and shadow mode before turning on escalation. |
| Static report | Read-only dashboard and incident review queue | Enforce role/tenant authorization, redact sensitive data, implement access logs and retention. Separate notification and containment authorization. |

Monitor throughput, delivery lag, rejected records, source heartbeat, duplicate rate, alert volume, investigator disposition, and transformation parity. These are proposed measures, not measured production KPIs. For a production change, require owner approval, source/version validation, access review, rollback plan, isolated test, staged rollout and verification of the actual system. Do not connect a real telemetry stream or automatically perform remediation from this lab.

## Test result and file guide

The standard-library unittest suite exercises 14 tests: expected alerts and benign exclusions, cross-tenant and equal-time guard, precise window boundary, reversal logic, duplicate replay, changed-ID rollback, late companion stability, missing/empty sources, malformed/duplicate-key JSON, schema/type checks, documentation IP validation, timezone/precision, dashboard escaping, persistent CLI replay and failure exit.

- [mini_siem.py](mini_siem.py) — validation, transaction, SQL runner, report generation
- [sql/](sql/) — versionable data model and three analytic queries
- [data/](data/) — deterministic synthetic fixtures
- [tests/test_mini_siem.py](tests/test_mini_siem.py) — behavioral validation
- [example-dashboard.html](example-dashboard.html) — generated static snapshot

## Official public references

- [NIST SP 800-92, Guide to Computer Security Log Management](https://csrc.nist.gov/pubs/sp/800/92/final) — foundational log-management concepts. See also [NIST's Log Management project](https://csrc.nist.gov/projects/log-management) for revision status.
- [SQLite JSON SQL functions](https://www.sqlite.org/json1.html) — source-specific JSON field extraction in the normalization query.
- [AWS CloudTrail concepts](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html) and [CloudTrail event types](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-events.html) — illustrative example of cloud audit management versus data events; the local schema is not a provider-specific parser and no AWS account or deployment is involved.
- [RFC 5737 documentation IP ranges](https://www.rfc-editor.org/rfc/rfc5737) — example ranges only.

This is educational software with original synthetic inputs; no compliance certification, provider-specific detection accuracy, employer achievement or production readiness is claimed.
