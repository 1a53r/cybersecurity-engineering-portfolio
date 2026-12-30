# Zero Trust decisioning for a distributed enterprise

**Portfolio reference implementation | fictional organization | synthetic claims only**

A small, runnable model of the policy decision behind Zero Trust Network Access (ZTNA). It demonstrates how an enterprise can move from broad network access to explicit, per-request authorization based on identity, device, role, location scope, session risk and time-bound approvals. It is a design exercise, not a deployed system, and makes no claims about a real employer or production results.

## Try it

Requires Python 3.9+; no packages, credentials or network access needed. From this directory:

```sh
python3 policy.py
python3 -m unittest -v
```

From Windows, `py -3 policy.py` and `py -3 -m unittest -v` work as well. To run with different **synthetic** input:

```sh
python3 policy.py --policy policy.json --requests requests.jsonl
```

The CLI emits one JSON audit event per request. Compare `network-change-no-approval` and `network-change-fresh-approval`: the same authorized role and healthy device cannot make the change without separate approval.

```json
{"decision":"DENY","policy_version":"2026-demo-v1","reason":"APPROVAL_REQUIRED","request_id":"network-change-no-approval"}
{"decision":"ALLOW","policy_version":"2026-demo-v1","reason":"POLICY_MATCH","request_id":"network-change-fresh-approval"}
```

All 23 included scenarios are covered by explicit expected decisions in `test_policy.py` (8 allows, 15 denies); the tests also cover claim types, policy validation, malformed records, boundary conditions, CLI invocation and minimal audit output. These are deterministic lab checks, not a measurement of how real users will experience a deployment.

## Scenario and constraints

A fictional geographically distributed service organization operates two branch sites and central business services. Its estate includes managed laptops, separately segmented IoT and guest devices, branch applications, cloud SaaS, vendor maintenance, central finance and security operations. The organization cannot assume traffic originating from a corporate subnet is trusted. A remote technician must never gain broad network reachability simply because a support session was approved. Operations must continue during predictable connectivity disruptions while preserving containment and auditability.

### Target architecture

```mermaid
flowchart LR
    subgraph Branch[Branch A or B: independent security zones]
      U[Managed workforce device]
      G[Guest network]
      I[IoT zone]
      B[Branch application]
    end
    V[External vendor: managed support device]
    ID[Identity provider: SSO and phishing-resistant MFA]
    E[Endpoint posture: MDM and EDR]
    R[Session risk and approval service]
    P[Policy decision point]
    X[Application access proxy / enforcement point]
    F[Central finance app]
    S[Security and administration app]
    L[Central security telemetry / SIEM]
    U --> X
    V --> X
    X --> P
    ID --> P
    E --> P
    R --> P
    P --> X
    X --> B
    X --> F
    X --> S
    X --> L
    P --> L
    G --> N[Internet only]
    I --> T[Explicit service allowlist]
```

**Trust boundaries.** Identity and device services authenticate and validate claims. The policy decision point (PDP) makes authorization decisions; an application proxy or equivalent policy enforcement point (PEP) enforces the decision. Receivers authenticate service identity and enforce app-level authorization; packet segmentation limits lateral paths. The guest and IoT segments do not inherit user access; IoT requires separately modeled workload identities and service-to-service policies. Do not deploy a proxy as the only authorization control.

**Reference design.** A conditional access/ZTNA layer brokers each application rather than exposing its network; separate admin and management planes; use managed endpoint posture, short-lived sessions, phishing-resistant authentication, conditional reauthentication and segmented workloads. Logs capture decisions and policy revisions. Re-evaluate context at access, session refresh and significant risk/posture changes, not solely at login. For privileged actions and vendor sessions, an approval is scoped to the requested resource, subject, action and expiry. The actual approval service—not an end user—must verify those bindings before issuing a valid claim.

## Threat model

| Risk | Asset / path | Design response | Evidence to collect |
|---|---|---|---|
| Stolen password or session | Identity to SaaS or branch apps | Phishing-resistant MFA, short-lived sessions, session risk, revoke tokens after suspicious behavior | Authentication events; controlled revoked-session check |
| Compromised or unmanaged endpoint | Workstation to internal app | MDM/EDR posture checks, state changes trigger reevaluation, remediation isolation | Controlled posture failure; deny reason; remediation log |
| Lateral movement between sites | Branch A to Branch B resource | Explicit role and site-scoped access; network segmentation; no flat VPN | Cross-site access negative test; segmentation logs |
| Overprivileged vendor or admin | Maintenance or management plane | Per-application role and approval binding, least privilege, separate admin identities, expiration | Approved ticket and access expiry; unauthorized action denied |
| Identity provider compromise or policy outage | PDP and enforcement path | Protect admin accounts, signed policy revisions, monitor issuer and policy health, fail closed for protected apps | Simulated control-plane failure and denied access; restoration runbook |
| Visibility loss | Logging pipeline | Tamper-resistant centralized logs, queue with bounded retention, alert on gaps; reconcile decision and enforcement events | Log delivery, lag, gap and completeness checks |

## Policy decision model

Inputs are **already-normalized, synthetic** claims (`requests.jsonl`); in production the PEP would validate identity token signatures/audience/expiry, device attestations, source provenance, and session approval bindings before the PDP sees them. The demo has no trust in claims supplied by an actual user and cannot grant any real access. Never expose it as an authorization API without a genuine trust and enforcement integration.

- Default deny: unknown resource/action, absent claims, invalid types, inactive identity or ungranted role/site.
- Every granted action requires low risk, managed/compliant device and phishing-resistant MFA. An elevated-risk session is routed to review or reauthentication in the reference design rather than silently accepted.
- Read and write actions have different authentication and posture freshness limits. Privileged network changes and vendor support require a separate approval.
- Approval flag is only a lab abstraction for a genuine server-validated, one-time, resource-bound, expiring approval. Repeated approvals, session revocation and issuer compromise are deliberately outside the simplified model.
- Logs are deliberately minimal (scenario ID, policy version, result and reason); a real implementation should include privacy-reviewed correlation IDs and integrate PEP events in a secured SIEM. Preserve access to decision reasons for troubleshooting without exposing internal authorization rules to end users.

Example rules in `policy.json` show allowed actions; all others remain blocked. There is no network connection, deployment command, live credential, simulated attack or security control bypass. The demonstration omits service identities, token verification, production cryptography, multi-factor enrollment, session resumption and real-time monitoring; those must be designed and validated during an implementation.

## Rollout plan

| Phase | Deliverables | Exit criteria (proposed targets, not observed results) |
|---|---|---|
| 0 — Discover, 0–30 days | Inventory applications, data and owners; map dependencies and privilege; benchmark incidents and access requests; agree outage strategy | 100% critical apps have named owners and a documented data class; dependency gaps tracked |
| 1 — Pilot, days 31–60 | Small branch and approved remote pilot; SSO and MFA; posture feed; start with policy evaluation in observation mode; compare decisions against real access events | 100% synthetic regression tests pass; zero unexpected privileged allows in controlled negative tests; pilot false-denial rate below 1% over an agreed week |
| 2 — Enforce, days 61–90 | Move approved application cohorts behind the PEP; enable device posture enforcement, scoped vendor/administrator tickets, segmented zones; remove corresponding broad access paths only after validation | 100% critical admin access requires approved, scoped, time-limited access; test failure and revocation procedures; no uncontrolled cross-site route |
| 3 — Mature, ongoing | Expand application cohorts; inventory nonhuman identities separately; reduce standing privilege; review exceptions monthly; continuous drift and health detection | Log delivery and enforcement correlation above 99.5%; ≥95% managed-device coverage among eligible devices; measured privileged access revocation within 5 minutes |

These thresholds are illustrative program gates and must be adjusted with application owners and business continuity requirements. Monitor support ticket volume and successful task completion—not just blocked sessions. Assign each exception a business owner, justification, compensating control, expiration and review date. Rollout rollback restores the *last reviewed restricted policy*; never simply reopen a flat network. If policy or posture services are unavailable, protected administrative and data access fails closed. Pre-approved local offline business continuity flows must be narrowly scoped, documented and designed independently rather than a bypass of the policy plane.

## Governance and tradeoffs

- **Security owner** maintains policy templates and decision logging; IAM and endpoint owners attest source data; application owners approve role/action definitions; change manager reviews tests and deploys signed/versioned revisions; incident response team owns revocation.
- **MSSP/MSP** may monitor authorized telemetry and operate within a narrowly defined, time-limited support scope. Enterprise retains policy approval, evidence ownership, exception decisions and periodic access attestation.
- **Operational cost:** managed-device checks and reauthentication can frustrate users; use risk-based freshness, pilot metrics, accessible recovery and documented remediation paths. An approval gate for every ordinary read is unnecessary; require it for sensitive operations and external maintenance instead.
- **Decision evidence:** test denial as thoroughly as approval. Version control, peer review, fixed regression fixtures, change tickets, post-change sampling and anomaly alerts support auditability. An allow decision in this demo is never an actual access grant.

### Files

- `policy.json` — declarative least-privilege resource/action rules.
- `policy.py` — deterministic decision engine and JSONL CLI.
- `requests.jsonl` — 23 fictional requests, including positive and negative access tests.
- `test_policy.py` — explicit regression outcomes, failure handling and CLI tests.

### Reference concepts

The policy decision/enforcement separation and continuous explicit authorization are informed by [NIST SP 800-207, Zero Trust Architecture](https://doi.org/10.6028/NIST.SP.800-207). The exercises and fictional reference architecture are original illustrations; they do not claim compliance or certification.
