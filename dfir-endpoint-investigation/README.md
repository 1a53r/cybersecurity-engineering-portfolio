# DFIR & endpoint investigation — evidence-led triage

**Case DEMO-DFIR-001** | Detection & response | Offline digital forensics exercise

A portfolio lab demonstrating how to preserve evidence integrity, reconcile endpoint/identity/network events and make defensible investigation decisions without mistaking temporal correlation for proof.

The evidence bundle is entirely fictitious and AI-assisted. Event records were constructed for this lab: they do not represent a real investigation, organizational assets, an employer's data or production experience. No live collection, malware, exploitation, network traffic, or containment is performed.

## Reproduce the example

Python 3.10+ (standard library only). Run from this folder:

```bash
python timeline.py
python timeline.py --json
python -m unittest discover -v
```

The CLI verifies SHA-256 and sizes of the three expected evidence artifacts before interpreting their contents. The expected output is [example-output.txt](example-output.txt): 3 artifacts and 11 normalized observations.

```text
DEMO-DFIR-001 | integrity verified: 3 artifacts | 11 observations
2026-10-14T13:00:00Z | E-001 | demo-ws-014 | process_start: approved fictitious office editor started under demo user
  Provenance: endpoint.jsonl:2; original time 2026-10-14T09:00:00-04:00
...
No automated attribution, compromise determination, or response action performed.
```

A missing or modified artifact or malformed record produces a concise error on stderr, exit code 2 and **no partial timeline**. The test suite simulates tampering on temporary copies; it never alters the retained fixture.

## Evidence workflow

1. **Preserve:** represent a retained evidence bundle and an independent hash baseline. No file updates are made by the CLI.
2. **Verify:** require the expected artifact names, exact byte lengths and SHA-256 values. Parse the same bytes already hashed, avoiding a second file read after verification.
3. **Normalize:** require explicit ISO 8601 timestamps with numeric offsets or Z. Convert event times to UTC while retaining the original timestamp, source artifact and record number. Reject duplicate event IDs and missing fields rather than silently making assumptions.
4. **Analyze:** sort by UTC event time, then source and event ID to make tied times deterministic. Clock alignment is not proof of causal ordering. Compare only events associated with the same endpoint and separate observed events from hypotheses.
5. **Report:** use the [case report](CASE_REPORT.md) to distinguish evidence, uncertainty, missing artifacts and authorized next steps.

| Artifact | Purpose | Known limit |
| --- | --- | --- |
| `evidence/endpoint.jsonl` | Process starts, sensor alert and sensor health example | No executable binary, hash, process tree or signing proof |
| `evidence/identity.jsonl` | Basic sign-in and MFA outcomes | No session/token records or device trust detail |
| `evidence/network.csv` | Allowed/denied flow metadata | No full packet capture, proxy request fields or volume |
| `evidence/manifest.json` | Hash/size baseline for the above artifacts | Unsigned, synthetic manifest; requires separately trusted provenance |

A SHA-256 match is an integrity check against the supplied baseline, **not a signature or proof** that the source was trustworthy, clocks aligned, coverage complete, or that the manifest itself was not altered. In real response, create a trusted hash at collection, use approved evidence storage and access controls, preserve retention/collection metadata and transfer records, and investigate immutable originals via verified working copies. Do not recompute the manifest to make a failing bundle appear valid. This lab models a single local fixture, not a full legal chain of custody.

## Tests

14 repeatable tests cover fixture/ordering/provenance, timestamp offsets, contradictory or malformed dates, equal-size hash tampering, byte-length changes, missing files, malformed manifest, unexpected manifest paths, duplicate event IDs, malformed JSON, missing fields, empty evidence source, malformed CSV records, and CLI success/fail-closed paths.

## Operational boundary

The reference intentionally reads only the three fixed local artifacts, rejects unexpected manifest paths and evidence symlinks, and accepts destination addresses only in RFC 5737 documentation ranges. It does not run commands against evidence or an endpoint, identify malware, infer network payloads, or issue response instructions to an EDR. The analyst's recommendations remain hypotheses and require organizational authority. For production investigations, consult management and legal counsel, approved evidence procedures, and the organization's incident response playbook.

## References

- [NIST SP 800-86, Guide to Integrating Forensic Techniques into Incident Response](https://csrc.nist.gov/pubs/sp/800/86/final) — forensic processing and IT incident investigation context; not a substitute for legal advice or current vendor-specific guidance.
- [NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final) — current NIST incident response guidance (April 2025) integrated with CSF 2.0.
- [RFC 5737, IPv4 Address Blocks Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc5737) — the lab uses these example-only address blocks.

The approach borrows the principles of evidence handling and incident risk management; this exercise is not an assertion of NIST conformance, a forensic certification or legal admissibility.
