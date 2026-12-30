# SaaS Security & Vendor Risk Toolkit

**AI-assisted clean-room portfolio demonstration.** All vendors, scopes, evidence identifiers, classifications, dates and findings are newly invented examples. This is an offline policy-review exercise, not a representation of any employer, live SaaS platform, contractual arrangement, incident, credential or production audit. No actual access or compliance is asserted.

## Case study

A fictional organization needs a repeatable review of third-party SaaS integrations: declared business capability, observed application privileges, intended data classification, scope-specific approval evidence, and the evidence needed to close a vendor exit. Procurement records alone cannot establish that application grants are correct or that access was revoked. The toolkit reconciles synthetic inputs and creates a prioritized queue for owners to review before a change or closure.

```mermaid
flowchart LR
    A[Declared requirements and data classification] --> R[Offline reconciliation]
    B[Scope catalog and recorded grants] --> R
    C[Approval and exit evidence register] --> R
    R --> Q[Prioritized findings]
    Q --> O[Owner and risk reviewer]
    O --> D[Reviewed change or evidence request]
    D --> A
```

## Run locally

Requires Python 3.10+; standard library only. From this directory:

```sh
python3 toolkit.py
python3 toolkit.py --format json
python3 -m unittest discover -v
```

On Windows, substitute `py -3` for `python3`. Use `--scenario other-fictional.json` for other synthetic scenarios. `toolkit.py` reads a local JSON file and writes the report to stdout; it performs no network calls, obtains no tokens, and invokes no third-party services or revocation endpoints. The included `sample-report.json` is a reproducible result; malformed or ambiguous input exits with status 2 and no report rather than implying assurance. Findings themselves do not produce an error exit code: this is a review tool, not an enforcement gate.

## Review logic and limitations

| Check | Decision logic |
|---|---|
| Scope mapping | Match precise fictional scope IDs to the declared requirements. Unknown catalog items require review rather than assumptions about their capability. Flag granted-but-not-required scopes and separately flag missing declared scopes; a missing grant is not an instruction to add it. |
| Data access | Compare recorded use classification to the vendor's recorded maximum and to the approval's authorized data class (public < internal < confidential < restricted). A scope string does not itself prove which records, tenants or users are reachable. |
| Approval | Each known granted scope of an enabled active integration needs documented approval for that integration and scope, a reviewer role, opaque artifact reference, review date, expiration and approved data class. Claims and denied approvals are not accepted. The review age must be no more than 90 calendar days (inclusive), and expiry must be on/after the as-of date. Thresholds are illustrative, not regulatory requirements. One approval per integration/scope; ambiguous duplicates are rejected rather than guessed. |
| Offboarding | Check recorded disabled state and zero residual grants alongside reviewed exit records for disablement, access and refresh-token revocation, credential retirement and data disposition. The exit evidence must relate to the current offboarding start and, for claimed offboarded status, completion must be no later than the claimed closure date. The reviewer may subsequently validate a historical artifact. A status field, a vendor assertion, a disabled UI entry or an old test alone cannot establish closure. |
| Invalid input | Check known references, duplicate IDs and keys, dates, categories and types. Missing evidence is a finding; malformed values are errors. Unknown scopes remain audit findings rather than invalid input. |

**Scope of proof:** recorded grants may be incomplete or inaccurate; approval records are not verified by the code against their artifacts. `RECORDS_CONSISTENT_WITH_CHECKS` only means supplied records did not trigger these rules. `EXIT_RECORDS_CONSISTENT_WITH_CHECKS` is not verified revocation, deletion, or proof of compliance. A production assessment needs provider-supported effective grant and delegated/application permission inventories; OAuth grants, token families, service accounts and independent credentials; data storage/disposition requirements; after-change verification; ownership and audit logs; and a separately reviewed understanding of actual provider semantics. The vendor-level exit checks simplify an evidence register that would normally track each integration, identity, tenant and credential family independently. Historical evidence is evaluated against its exit chronology rather than a rolling freshness requirement. In-progress offboarding is never represented as complete.

The priority queue sequences owner review, not exploitability or CVSS. **P1:** review urgently (unknown grants, privileged or sensitive overreach, residual access at exit, unsupported revocation). **P2:** evidence and risk-review gaps or less-sensitive read grants. **P3:** reconcile a declared capability not present in recorded grants; an approved scope could be unnecessary, in which case correct the requirement rather than expand privileges. A qualified owner confirms context and operational impact, then follows a reviewed change process; the toolkit never changes access.

## Fictional demonstration result

| Item | Result |
|---|---:|
| Vendors | 5 |
| Integrations | 5 |
| Findings | 16 |
| P1 / P2 / P3 | 12 / 2 / 2 |

- `V-01`: exact declared and granted privileges with dated approval; no findings against supplied records.
- `V-02`: undocumented and extra grants, expired approval and data-class ceiling conflict; six review items.
- `V-03`: dated approval beyond the review-age limit and unsupported persistent-access approval; four review items including a catalog gap.
- `V-04`: claimed closure with a recorded enabled integration and residual grant, missing/unsupported/out-of-window exit evidence; six review items. Correct the closure record, obtain independently supported evidence, and coordinate verified revocation as an authorized change.
- `V-05`: supplied exit records match the required chronology and recorded grants are empty; **record consistency only**, not actual closure verification.

All results derive from `scenario.json`; none are real findings or claims of business impact.

## Operating model

Use the [questionnaire and evidence register](questionnaire.md) at intake, after material scope or data changes, during periodic risk reviews, and before closing an offboarding request. Assign a business owner for requirements, a technical owner for grant validation, a data owner for classification and retention, an independent risk reviewer for evidence, and a change owner for controlled remediation. Preserve evidence according to an approved retention schedule; only use stable opaque references in the report, never secrets, token contents or sensitive documents.

Suggested metrics: percentage of known enabled integrations with evidence-backed approval and a documented owner; number and age of excess or unknown grants; time to resolve P1 findings; exit closure backlog with unsupported evidence. Establish denominator, collection completeness, reporting period and target with owners; the fixture is not a baseline for a real organization.

## Public guidance

- [RFC 9700 / OAuth 2.0 Security BCP](https://www.rfc-editor.org/rfc/rfc9700.html), especially access token privilege restriction (§2.3) and refresh token protection (§4.14). The demo's synthetic scope comparison is an illustration of least privilege, not a complete OAuth security implementation.
- [RFC 7009 / OAuth 2.0 Token Revocation](https://www.rfc-editor.org/rfc/rfc7009.html), describes a revocation mechanism for OAuth tokens and implementation-dependent effects. Validate provider behavior and any token family requirements; no revocation request is performed here.
- [NIST Cybersecurity Framework 2.0](https://doi.org/10.6028/NIST.CSWP.29), GOVERN / Cybersecurity Supply Chain Risk Management (GV.SC), especially lifecycle risk assessment and post-relationship planning (GV.SC-07, GV.SC-10). These sources inform the illustrative questions and workflow; the toolkit does not demonstrate framework compliance.

## Files

- `scenario.json` — fictional scope catalog, vendors, integrations, approval and exit evidence records.
- `toolkit.py` — deterministic offline review CLI.
- `sample-report.json` — reproducible JSON result.
- `questionnaire.md` — intake, lifecycle and exit questionnaire and evidence register template.
- `test_toolkit.py` — 15 regression tests, including exact date boundaries, least privilege, missing/stale evidence, unknown scopes, unsupported exit claims, invalid input and CLI determinism.
