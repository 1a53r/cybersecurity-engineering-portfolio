# SOC & MSSP Performance Dashboard

> **AI-assisted portfolio demonstration · Synthetic data only**
>
> A reproducible, offline executive dashboard showing how a security operations leader can translate telemetry, outsourced response performance, audit evidence and service-level obligations into operational decisions. Nothing here is connected to a real provider, employer, SIEM or incident response platform.

![Generated preview of six headline metrics](dashboard-preview.svg)

**[View the complete generated HTML dashboard](dashboard.html)** — download and open the file locally for the fully styled, self-contained interactive-free report (GitHub's file viewer may display HTML source rather than render it).

## Quick start

Python 3.10+ (standard library only). From this lab's directory:

```bash
python dashboard.py
python -m unittest discover -v
```

Open `dashboard.html` in a browser. The default command also refreshes the static SVG preview. To reproduce the exact fictional input:

```bash
python generate_fixture.py
python dashboard.py
```

Use custom file locations:

```bash
python dashboard.py --input data/synthetic_soc.json --output local-report.html --snapshot local-preview.svg
```

The report uses no network connections, secrets, JavaScript, or external assets. No real telemetry or contractual information is embedded.

## Why this matters

MSSP reporting is often a combination of vendor-generated summaries, case-system evidence, and coverage assessments. Aggregated SLA figures are particularly easy to misinterpret when pending cases are counted as successes or missing timestamps as zeros. This example is deliberately built from a single evidence-level intake dataset and makes eligibility explicit.

### Data flow

```
Reproducible synthetic case records ──┐
Fictional severity thresholds ────────┼── Strict validation ── case metrics ──┐
Provider/objective validation matrix ─┘                                       │
                                                         Provider comparison ┤
                                                         Backlog/exceptions ─┤
                                                         Executive decisions ┤
                                                                            ▼
                                                             Offline HTML + SVG
```

The checked-in fixture defines 24 fictional case intakes, two fictional service providers, three priority tiers, and six planned detection objectives per provider. A fixed UTC snapshot ensures that repeated runs are reproducible.

### Headline sample

| Measure | Computed value | Evidence |
|---|---:|---|
| Case intake volume | 24 | Cases opened in the defined snapshot window |
| Acknowledgement SLA | 81.0% | 17 met / 21 eligible; 2 pending; 1 unknown |
| Containment SLA | 65.0% | 13 met / 20 eligible; 3 pending; 1 unknown |
| Open backlog | 9 | Includes 3 unresolved P1 cases; contained but not closed cases remain open |
| Validated detection coverage | 58.3% | 7 validated / 12 expected provider-objective pairs |
| Median signal-to-detection time | 33 min | 23 complete timestamp pairs, 1 missing |

### Provider comparison

| Measure | Provider A | Provider B |
|---|---:|---:|
| Acknowledgement SLA | 100.0% (11/11) | 60.0% (6/10) |
| Containment SLA | 90.0% (9/10) | 40.0% (4/10) |
| Validated objectives | 4/6 | 3/6 |

These are **invented sample values** and are not a ranking of real providers, observed production results, or external benchmarks.

## Measurement rules

### SLA decisions

- **Clock:** Intake-to-acknowledgement and intake-to-containment, continuous UTC minutes (not business hours). It begins when a case opens in the provider's queue.
- **Met:** Recorded relevant milestone elapsed time is less than or equal to its severity target.
- **Breached:** Recorded milestone elapsed time is greater than the target, or its timestamp is absent, the case stage does not indicate that milestone has occurred, and the cutoff is strictly later than the target deadline.
- **Pending:** Milestone not yet completed and the deadline has not passed.
- **Unknown:** Case stage implies completion of that milestone but the timestamp is missing; this is an evidence gap, not an automatic pass or fail.
- **SLA rate:** `met / (met + breached)`. Pending and unknown are reported but excluded from the denominator. Where no cases are eligible, rate is undefined and displayed as an em dash.
- **Window:** Cases opened at or after the start and at or before the snapshot cutoff; earlier-intake cases, even if still open, are deliberately outside this dataset. Production reporting would ingest and reconcile carry-over backlog separately.

| Fictional severity | Ack target | Containment target |
|---|---:|---:|
| P1 | 15 min | 120 min |
| P2 | 60 min | 480 min |
| P3 | 240 min | 1,440 min |

These values are created for the exercise. They are neither NIST thresholds nor real vendor service-level commitments.

### Response and detection

- Signal-to-detection uses the difference between `signal_at` (first known synthetic signal) and `detected_at`, only where both exist. This is not attacker dwell time: the first observed signal is not necessarily incident onset.
- Acknowledgement/containment elapsed-time percentiles include only completed observations with a valid timestamp, whether late or on time. Median is the ordinary midpoint; p90 uses nearest rank, index `ceil(0.9*N)` in the ascending list.
- Coverage counts validated provider/objective pairs, rather than counting rules or assuming logged telemetry proves detection. The denominator is all required pairs explicitly listed in the fixture. Validation here is a fictional status, not a claim of demonstrated field efficacy.
- Open backlog means stage is not closed. Sorting is priority order, then descending intake age, then case ID; provider comparison display is stable by provider ID. Equal lowest provider rates are listed together, not arbitrarily broken.
- The exception panel includes cases with evidence gaps or one or more breached milestones; unique case count is not the count of breached milestones.

## Executive interpretation and tradeoffs

The fictional exercise highlights three unresolved critical cases and containment misses at both providers. An executive would request action-level owners and timing for overdue P1 cases first, then use provider-level scorecards to ask why certain containment clocks were missed. Provider B's lower eligible containment rate warrants a focused case review (not an automatic contractual conclusion), while the two providers have five unvalidated detection objectives between them.

A small denominator can produce volatile rates. No comparison should be treated as statistically demonstrated underperformance. A live dashboard would incorporate agreed pause and severity-change rules, contractual clock exclusions, handoff timestamps, carry-over backlog, approved maintenance exceptions, incident classification criteria, data quality controls, enterprise telemetry provenance and independent service-provider validation.

## Framework references

These sources inform the governance and incident-response framing. The toy thresholds, synthetic figures, metrics implementation, and dashboard layout are original illustrative choices.

- [NIST Cybersecurity Framework (CSF) 2.0](https://www.nist.gov/cyberframework) — organize oversight around Govern, Identify, Protect, Detect, Respond, and Recover outcomes.
- [NIST SP 800-61 Rev. 3: Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final) — emphasizes integrating incident response within risk management and coordinated detection, response, recovery, and performance oversight.
- [CISA: Cybersecurity Incident & Vulnerability Response Playbooks](https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf) — illustrates response coordination and repeatable operational playbooks.

## Files

- `dashboard.py`: validation, calculations, recommendations and two static renderers.
- `generate_fixture.py`: deterministic constructor for `data/synthetic_soc.json`.
- `test_dashboard.py`: tests expected totals, SLA boundaries, open and incomplete cases, missing evidence, ties, zero denominators, validation, escaping, and actual CLI output.
- `dashboard.html`: complete report rendered from the fixture.
- `dashboard-preview.svg`: generated headline-metric image for GitHub's README preview.

## Production boundaries

The code demonstrates measurement design and governance reasoning, not a production MSSP integration. It is an AI-assisted synthetic lab intended for individual review and validation. In production, authenticate upstream feeds, isolate permissions, use a durable evidence store, implement role-appropriate dashboard views, and validate metrics with contract owners. Avoid publishing incident metadata, provider-specific performance, internal use cases or employer data.
