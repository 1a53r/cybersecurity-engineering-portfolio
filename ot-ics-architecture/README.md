# OT/ICS security architecture and conduit assurance

**AI-assisted portfolio demonstration.** Original fictional packaging facility and synthetic inventory/conduit records; no employer information, equipment interfaces, addresses or real telemetry. This is a defensive architecture and audit exercise, not a production deployment, a safety assessment, or a representation of actual professional results.

## Business problem

A distributed manufacturing organization needs to report production performance to enterprise systems without exposing the process network, while permitting narrowly scoped engineering maintenance. Legacy controllers may be difficult to update or monitor directly. Production continuity and protection functions take precedence over disruptive security interventions. The challenge is to know which devices exist, which cross-zone communications are documented, and where evidence is missing—without transmitting traffic to equipment.

## Reference architecture

```mermaid
flowchart TB
  subgraph ENT[Enterprise IT zone]
    B[Business reporting]
  end
  subgraph DMZ[Industrial DMZ]
    D[Data relay]
    M[Maintenance broker]
  end
  subgraph SUP[Supervisory zone]
    H[Historian]
    E[Engineering station]
  end
  subgraph CELL[Production-cell zone]
    G[Sensor gateway]
    C[Cell controller]
  end
  subgraph SAFE[Independent protection island]
    P[Protective system]
  end
  B -->|C-02 report retrieval| D
  H -->|C-01 summarized telemetry export| D
  G -->|C-03 approved sensor summary| H
  M -.->|C-04 temporary approved maintenance| E
```

**Arrow meaning:** documented logical initiation direction for a fictional application-level exchange, not firewall configuration, packet routes, production instructions, or an assertion of unidirectional hardware. Pair each permitted exchange with boundary enforcement, application authorization, source and destination identity, owner, purpose and change record. A response on an approved session does not constitute permission for new sessions in the reverse direction. The independent protection zone has no network conduits in this particular model; its evidence comes from approved offline record review and the safety lifecycle. Real protective architectures must be determined with the applicable safety authority rather than generalized from this diagram.

No enterprise-to-cell route is approved. Enterprise services consume sanitized summaries from the industrial DMZ, not from the process layer. Maintenance is brokered, individually authorized, time-bound, reviewed, and logged; vendor or administrator access is never general network reachability. Same-zone flows need a separate service-level assessment; the audit deliberately does not call them allowed.

## Run the audit

Python 3.10+; standard library only. Run from this module directory:

```sh
python3 audit.py
python3 audit.py --format json
python3 -m unittest discover -v
```

On Windows, substitute `py -3` for `python3`. The CLI reads only `scenario.json` by default; `--scenario path/to/fictional.json` accepts another synthetic scenario. The script does not use sockets, network libraries, device protocols, packet capture or any live data source. It does not modify files or equipment; output goes to stdout. A malformed scenario fails with an error instead of implying compliance.

### Deterministic lab results

| Measure | Fixture result |
|---|---:|
| Registered fictional assets | 8 |
| Observed flow summaries | 11 |
| Match to documented conduit at observation time | 4 |
| Owner review required | 6 |
| Same-zone, outside this cross-zone audit | 1 |
| Inventory/evidence gaps | 6 |
| Expired maintenance approval as of report date | 1 |

Example: `F-004` matches its temporary approval window; `F-005` is the same tuple outside that window, so requires review. A direction reversal (`F-007`), an undocumented enterprise-to-cell observation (`F-006`), or an unregistered device (`F-009`) are not automatically classified as malicious or blocked; these are evidence requiring investigation. `F-008` conflicts with the design’s isolated protection boundary and warrants coordination with the safety owner. `sample-report.json` is the deterministic output for this specific fixture; the test suite verifies these outcomes independently.

The report uses exact source, destination and service tuples without wildcard matching. Rule expiration is inclusive at **observation date**; a later report separately identifies expired approvals. In deployment, normalize initiator rather than packet direction, validate timestamps/time zones, and use verified identities and approved session logs. A match only demonstrates agreement with the documented list, not operational authorization, enforcement correctness, live network reachability or safety certification. No negative finding establishes an attack or actual vulnerability.

## Threat model and response ownership

| Concern | Proposed preventive control | Detective evidence / safe next step |
|---|---|---|
| Unapproved cross-zone reachability | DMZ mediation, deny-by-default design, source/destination-specific conduits | Boundary-flow summaries versus the approved inventory and change register; OT network owner evaluates the deviation |
| Unauthorized or expired maintenance | Named identities, phishing-resistant MFA where supported, brokered scoped sessions and expiring approval | Broker logs, identity events and maintenance/change reconciliation; suspend access only with operations coordination |
| Incomplete device inventory | Named asset owner, criticality, approved passive inventory evidence and configuration records | Compare inventory with authorized observation summaries; unknown devices enter engineering review |
| Missing restoration evidence | Maintain protected backups of applicable configurations; engineer-approved restoration exercises | Time-stamped validation and documented recovery plan, preferably on an offline test environment |
| Unexpected protection-zone connectivity | Independently governed protection architecture and controlled offline review | Escalate to safety authority and operations; preserve evidence and do not alter protection functions |
| Loss of monitoring visibility | Health reporting on passive telemetry/log collectors, independent out-of-band record review | Detect gaps, verify collection with asset owner; do not enable instrumentation on protected or fragile equipment merely to fill a dashboard |

## Safety and availability tradeoffs

- Start with approved architecture diagrams, change records, inventories and passive observations from established collectors. No scanning or test sessions on live equipment are needed for this lab. If additional visibility is needed in reality, use vendor-supported methods and obtain asset-owner authorization; some equipment must remain uninstrumented.
- Apply patches or boundary policy changes only after engineering review, vendor compatibility assessment, validation in a representative non-production environment, approved maintenance window, operator sign-off, recovery plan and documented rollback. Never infer that a security update is safe solely because it passes an IT vulnerability check.
- The incident-response duty officer coordinates with operations and safety authorities before any containment that changes connectivity or process visibility. Avoid automated isolation or firewall changes based solely on this audit. Containment actions need a site-specific safety and availability assessment.
- IT outage or collector loss must not force unsafe plant changes; establish site-specific continuity and fail-safe procedures with engineering. For the protection function, maintain the independently validated safety design. Even a valid backup timestamp is evidence of validation only, not proof of recoverability today.

## Governance and measurement

**Owners:** OT engineering owns functional dependencies and restoration. Safety authority owns protective functions and accepts safety-related changes. IT/network engineering owns approved conduit implementation. Cybersecurity owns monitoring and audit methodology; MSP/MSSP monitors only agreed evidence under the operations escalation procedure, not autonomous changes. A designated change authority approves exceptions, purpose, expiry, rollback and evidence.

**Rollout gates** (proposed targets, not observed outcomes):

1. **Discover:** document 100% of known critical assets with a named owner, zone and process impact; explicitly log unknowns and evidence limitations.
2. **Baseline:** achieve owner-approved documentation for 100% of observed critical cross-zone flow classes seen in the agreed representative window; compare proposed filters in a representative offline environment.
3. **Pilot:** demonstrate required application behavior and reviewed negative cases in controlled lab validation; after approved deployment, monitor process health and log collection before expanding.
4. **Sustain:** review expired or unowned rules monthly; maintain critical restoration evidence on a risk-defined cadence; reconcile inventory and observed identity drift; track false-review rates, evidence gaps and time to assign owner. The 90-day evidence threshold in this demonstration is illustrative, not a universal OT standard.

**Reference guidance:** [NIST SP 800-82 Rev. 3 — Guide to Operational Technology Security](https://csrc.nist.gov/pubs/sp/800/82/r3/final) emphasizes OT-specific performance, reliability and safety concerns. [CISA — Foundations for OT Cybersecurity: Asset Inventory Guidance](https://www.cisa.gov/sites/default/files/2025-08/joint-guide-foundations-for-OT-cybersecurity-asset-inventory-guidance_508c.pdf) describes inventory and criticality as foundations of defensible OT architecture. These sources inform the design exercise; no compliance, certification, or alignment attestation is claimed.

## Files

- `scenario.json`: synthetic zone, inventory, approval and observation data.
- `audit.py`: offline report generator and strict input validation.
- `sample-report.json`: reproducible JSON output for the included fixture.
- `test_audit.py`: 13 regression tests covering direction, service, ownership, approvals, dates, protection segregation, fail-closed input and CLI determinism.
