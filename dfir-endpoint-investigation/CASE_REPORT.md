# Case report | DEMO-DFIR-001

**Classification:** fictional lab · **Status:** open, suspicious activity under review · **Scope:** two fictional workstations, 2026-10-14 UTC

## Executive disposition

An identity event, an endpoint software-provenance alert and later HTTPS flow occurred on the same fictional workstation, `demo-ws-014`. The observations warrant analyst investigation, but they do not establish compromise, data disclosure, unauthorized software, malicious sign-in, or causation.

**Recommended decision:** prioritize this as an investigation, preserve the available artifacts, and request corroborating records through authorized response channels. Consider targeted containment if corroboration or critical business risk justifies it and the incident owner authorizes it. No containment, account action, or connection was performed.

## Evidence and timeline

The local CLI validated the three supplied files against the manifest; the manifest is a demonstration baseline rather than independent collection proof. The event IDs and file/line references below are audit pivots, not cryptographic signatures.

| UTC time | Evidence | Observation | Interpretation / caveat |
| --- | --- | --- | --- |
| 13:00:00 | E-001 · endpoint:2 | Approved editor started on ws-014 | Baseline behavior within supplied data |
| 13:00:00 | E-005 · endpoint:5 | Scheduled scan on ws-015 reported no findings | Separate endpoint; not a clean bill of health |
| 13:05:00 | I-001 · identity:2 | Failed sign-in, MFA not requested on ws-014 | Ordinary failure is plausible; not proof of malicious authentication |
| 13:18:00 | I-002 · identity:1 | Sign-in succeeded with MFA passed on ws-014 | Authentication outcome is recorded; legitimacy of actor/session is unresolved |
| 13:19:00 | N-001 · network:3 | DNS flow allowed on ws-014 | No query subject or payload supplied |
| 13:20:00 | E-002 · endpoint:4 | Unclassified utility began; signer metadata absent on ws-014 | Missing signer information does not establish that an executable is unsigned or malicious |
| 13:20:30 | E-003 · endpoint:3 | Sensor flagged unknown software provenance | Analyst review signal, not final malware verdict |
| 13:22:00 | N-002 · network:2 | HTTPS flow allowed on ws-014 | Destination is a documentation-only address; no payload or transfer volume establishes content or exfiltration |
| 13:22:10 | N-003 · network:4 | HTTPS flow denied on ws-015 | Different endpoint; no evidence supports linking the deny to ws-014 activity |
| 13:24:00 | E-004 · endpoint:1 | Sensor reported healthy on ws-014 | Coverage signal; not proof of absence of suspicious activity |
| 13:24:00 | I-003 · identity:3 | Sign-in succeeded on ws-015 | Separate endpoint and actor; contemporaneity alone does not connect events |

Original timestamps include `-04:00`, `+01:00`, and `Z`; the program normalizes explicit offsets into UTC. Independent source clock skew remains unmeasured.

## Working hypotheses and evidence gaps

| Hypothesis | Supporting observation | What could change the assessment |
| --- | --- | --- |
| Legitimate, unclassified business software triggered a reputation alert | E-002/E-003; signer field absent | Obtain signing metadata, executable hash and software/change inventory through approved source. Validate against endpoint owner and change record. |
| Potentially unauthorized software execution | E-002/E-003 and later N-002 | Confirm full process tree, executable provenance and network attribution. No supplied evidence links a process to a network flow. |
| Identity compromise | I-001 followed by I-002 | MFA success alone is not exoneration; obtain session context, MFA method, device trust and corroborating identity signals. Current evidence does not establish compromise. |
| Potential data loss | N-002 records an allowed outbound flow | No volume, content, destination ownership, application identity or DLP result. Not determinable from the fixture. |

## Response plan & decision gates

| Phase | Action proposed | Owner / gate | Evidence or user-impact limit |
| --- | --- | --- | --- |
| Detect | Open an incident-analysis record for ws-014, preserve verified originals and timeline, retain observations and hypotheses separately | Incident lead / SOC | Keep workspace scope isolated; record uncertainty |
| Respond: analyze | Request approved EDR process and signing metadata, inventory/change tickets, identity session details, proxy/DNS logs, and clock-source records | IR lead; identity and endpoint owners | Collect only relevant evidence under approved authority |
| Respond: contain | If credible corroboration or unacceptable business risk emerges, evaluate least-disruptive scoped containment and involve the incident owner | Authorized IR and business owner | No automatic isolation or account disablement; consider continuity and preserve evidence |
| Recover | If compromise is confirmed and remediation approved, validate endpoint coverage, identity access and restoration against a documented baseline | Endpoint/identity owners and incident lead | Confirm business readiness; do not assert successful recovery before validation |
| Improve | Record case disposition, investigation latency and evidence gaps; revisit telemetry completeness and prioritization | Program owner | Metrics require real adjudicated incidents, not lab output |

The response phase framing follows [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final). Evidence processing and preservation considerations are informed by [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final). This fictional report is illustrative; it does not claim a production investigation, legal admissibility or formal NIST assessment.
