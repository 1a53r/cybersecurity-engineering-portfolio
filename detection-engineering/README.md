# Detection engineering lab

A vendor-neutral, offline detection-as-code example for security operations. The lab turns normalized authentication and endpoint telemetry into explainable alerts, with version-controlled thresholds, stable evidence IDs, and reproducible behavioral tests.

**Scope:** Original fictitious telemetry. No live SIEM connection, credentials, real incidents, employer data, or containment actions. The detector is a demonstration, not a production SIEM.

## Run it

Requires Python 3.10+ (standard library only). From this directory:

```bash
python detect.py
python detect.py --json
python -m unittest discover -s tests -v
```

Default fixture: 18 events (intentionally shuffled), three alerts.

| Rule | Severity | What the fixture shows |
| --- | --- | --- |
| DET-001 | High | Five failures followed by a success for one identity/source pair |
| DET-002 | Medium | Five distinct identities with failures from one source inside a five-minute rolling window |
| DET-003 | High | Endpoint sensor reported disabled |

Benign fixture events include two failed logons before a successful retry, an endpoint tamper-blocked signal, and a healthy endpoint. None of those events independently trigger an alert.

## Detection contract

| Rule | Trigger | Correlation semantics | Operational limit |
| --- | --- | --- | --- |
| DET-001 | ≥5 failures in preceding 10 minutes, then a success | Case-normalized identity + normalized source IP; a success resets the sequence. Time boundary inclusive. | Shared devices, service accounts, or legitimate password retries can match. Authentication context is not proof of compromise. |
| DET-002 | ≥5 distinct failed identities from one source within 5 minutes | Rolling event-time window; once per active threshold episode, rearms after the distinct count falls below threshold. | NAT, proxies and centralized authentication can aggregate legitimate activity; low-and-slow or distributed patterns may evade this rule. |
| DET-003 | Explicit sensor-disabled event | Per endpoint event; evidence contains its stable event ID. | Planned agent replacement or maintenance may be legitimate; "tamper blocked" is not treated as disabled. |

Events are sorted by UTC event time, with event ID as a deterministic tie-breaker; same-time ordering is not evidence of causality. Malformed timestamps, unknown event kinds/outcomes, malformed IPs, and duplicate event IDs are rejected rather than silently discarded. Blank lines are permitted. The API is an offline batch reference and intentionally does not implement durable state, stream watermarking, or cross-run deduplication.

### Why these signals?

These rules prioritize suspicious identity access and visibility loss without treating any single pattern as confirmation that an attacker is present. Evidence IDs support analyst pivots. A static severity rating reflects the lab's prioritization; production severity should account for asset criticality, privileged identities, maintenance, corroboration, and business context.

## Normalized data and SIEM mapping

The local schema deliberately separates a raw provider-specific field from a normalized meaning. Before deploying a rule in a new SIEM, validate field types, action/outcome dictionaries, timestamps, source attribution, and ingestion completeness on authorized telemetry.

| Local field | Candidate SIEM equivalent |
| --- | --- |
| timestamp | Event time / TimeGenerated |
| kind | Authentication or endpoint event category |
| user | Account identifier (prefer a stable unique ID in production) |
| source_ip | Client address, not intermediary address when trustworthy |
| outcome | Consistently normalized sign-in outcome |
| device | Endpoint ID |
| action | Validated EDR health/tamper event |
| event_id | Stable event identity / correlation reference |

Illustrative KQL for a **hypothetical** normalized Sentinel/ADX table named `NormalizedSecurityEvents`:

```kusto
// ATTENTION: fixed buckets, not identical to the Python rolling rule.
NormalizedSecurityEvents
| where Kind == "auth" and Outcome == "failure"
| extend NormalizedUser = tolower(User)
| summarize FailedAccounts = make_set(NormalizedUser, 1024),
            Evidence = make_set(EventId, 1024)
        by SourceIp, Bucket = bin(TimeGenerated, 5m)
| where array_length(FailedAccounts) >= 5
| project Bucket, SourceIp, AccountCount = array_length(FailedAccounts), Evidence
```

A five-minute bucket can miss patterns crossing a bucket boundary. Its bounded sets also differ from the exact count and evidence window of the fixture. For production parity, implement rolling correlation in the target platform, include overlapping scheduled lookback, deduplicate by a stable alert key, and replay tests around the time boundary. The above query is an explanatory translation, not a live-tested connector-specific rule.

An endpoint signal is a simpler mapping:

```kusto
NormalizedSecurityEvents
| where Kind == "endpoint" and Action == "sensor_disabled"
| project TimeGenerated, Device, EventId
```

Use the actual EDR provider's documented telemetry taxonomy to distinguish degraded, disabled, disconnected, and blocked actions. Validate that mapping before release.

## SOC triage guide

**DET-001 — suspicious success**

1. Confirm the target identity and event timestamps.
2. Review available MFA outcome, device trust, geographic consistency, and session issuance.
3. Compare the pattern with known helpdesk/password-change activity.
4. Escalate to identity operations if corroborated. Session revocation and account restriction require approved incident response procedures.

**DET-002 — multi-account failure pattern**

1. Review distinct accounts, affected applications, and source ownership.
2. Check whether the IP represents a corporate VPN, proxy, NAT gateway, or a shared monitoring service.
3. Review contemporaneous success and MFA signals; assess exposure of privileged or service accounts.
4. Record the rationale and disposition; escalate based on corroboration and organizational policy.

**DET-003 — endpoint visibility loss**

1. Validate device inventory and maintenance status through an approved source.
2. Check last healthy telemetry and corroborating endpoint/network alerts.
3. Escalate unexpected loss of coverage to endpoint operations. Reinstallation, host isolation, and similar actions stay within authorized procedures.

## Tuning and validation

Modify a **copy** of `rules/thresholds.json` and pass it with `--settings`. All four fields are positive integers.

- `failure_count` and `failure_window_minutes`: increasing either does not have the same effect; more failures makes detection more selective, while a longer window can capture more activity.
- `spray_accounts` and `spray_window_minutes`: tune for the organization's login volumes and network architecture. A low account threshold in a shared egress network is likely to create noise.
- Prefer narrowly scoped, documented, owner-approved, expiring suppressions with retained audit evidence. Avoid hard-coding broad exclusions or automatically permitting a source only because it appears frequently.

A mature operational workflow measures alert volume, duplicate rate, adjudicated precision, time to triage, and coverage against labeled scenarios; establish risk acceptance with security owners before moving changes into production. Synthetic fixture results validate **logic**, not real-world accuracy, detection recall, or operational readiness.

## File map

- `detect.py` — normalization, correlation, output and CLI
- `rules/thresholds.json` — configuration
- `data/synthetic_events.jsonl` — synthetic labelled-by-design fixture using documentation IP ranges
- `tests/test_detection.py` — repeatable tests of detections, false-positive controls, normalization, and input validation

The exercise is AI-assisted and review-ready; do not represent its example results as prior production achievements.
