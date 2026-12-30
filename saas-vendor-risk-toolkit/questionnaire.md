# Illustrative SaaS vendor security questionnaire and evidence register

**Blank assessment template with newly generated fictional examples only.** Adapt questions and review cadence to the service, contract, data and risk context. A yes/no answer is a claim until a reviewer validates appropriately scoped evidence. Record unknowns and exceptions; never collect credentials, access tokens, production configurations or sensitive files into a public portfolio.

## 1. Intake and architecture

| Question to resolve | Evidence to request privately in a real assessment | Accountable role |
|---|---|---|
| What business capability is needed? Which integrations, tenants, environments and users are in scope? | Service purpose, architecture/data-flow summary and named owner | Business owner |
| What categories and classifications of data are processed, including derived data, logs and backups? Where is it stored and transferred? | Data inventory, data-flow record, classification and retention assessment | Data owner |
| Which OAuth scopes, application permissions and non-OAuth credentials are requested? Which are strictly necessary? | Provider scope documentation, declared requirement per scope, effective-privilege export for relevant integration and environment | Technical owner |
| Is authorization bound to intended resource and action? How are tokens and credentials protected and refreshed? | Architecture/design evidence of appropriate audience, token lifetime, protections and credential lifecycle | Identity/security owner |
| What privileged administration, persistent access or background processing is involved? | Purpose-specific privileged access justification and independent approval evidence | Security reviewer |
| What are the supply-chain dependencies and subcontractor roles? | Scoped dependency list and applicable contractual/data-handling terms | Vendor risk owner |
| How are tenant separation, access control, recovery and monitoring managed? | Relevant independent assurance or control design and implementation evidence; verify scope and date | Risk reviewer |
| How are incidents reported and service changes communicated? | Notification commitments, contact path and agreed response roles | Contract/service owner |

## 2. Ongoing review

| Question | Evidence / action |
|---|---|
| Do grants still match the approved business need and current data classification? | Reconcile declared requirements and effective privileges; review each exception and owner. No automatic removal without dependency and change review. |
| Are approved scope records current? | Review dates, expiration, authorized class, artifact reference and reviewer identity/role. Confirm exact integration, tenant and scope. |
| Did the vendor environment or data use materially change? | Reassess data flows and contract constraints; revisit approval before enabling newly requested permissions. |
| Are there unowned or unknown access paths? | Complete and reconcile integration and credential inventories; assign accountable owners and verify coverage. |
| Is risk acceptable? | Record decision, residual risk, compensating controls, owner, due date and expiration; escalate exceptions rather than silently treating them as approvals. |

## 3. Exit checklist

| Check | Evidence to validate | Reviewer question |
|---|---|---|
| Application disabled | Approved change record and independently reviewed provider/application status | Are the affected integration, tenant and identities named? Does this record relate to the current exit? |
| Access and refresh revoked | Provider-supported revocation evidence and independent post-change validation for actual token/credential families where available | Does evidence cover residual, refresh and delegated access, not just user interface disablement? |
| Independent credentials retired | Evidence covering related service accounts, API credentials and automation credentials or an explicit documented non-applicability assessment | Are all applicable credential sets represented? |
| Data disposition reviewed | Contractual return, validated deletion, or documented authorized retention with scope, reason and expiry | Are data copies, backups and applicable retention obligations covered? If retained, is the restriction approved and monitored? |
| Closure review | Reconciled access/evidence register, unresolved issues and responsible sign-off | Do actual completion dates precede claimed closure? Are claims substantiated? |

The lab uses four simplified required exit checks and recorded integration state. Real programs should track each artifact and target separately; absence of an application in a single export does not prove absence of access. Keep review procedures read-only until a separately authorized change is approved.

## 4. Evidence register template

Example rows are fabricated, opaque references and deliberately not URLs. Replace placeholders only in a private approved environment; do not publish actual records.

| ID | Vendor / target | Control or scope | State | Completed / reviewed | Expiration | Data class authorized | Reviewer role | Artifact reference | Disposition |
|---|---|---|---|---|---|---|---|---|---|
| A-01 | V-01 / I-01 | summary.read | approved | — / 2025-11-02 | 2026-01-31 | internal | Risk reviewer | FICTIONAL-REVIEW-01 | Within illustrative window as of 2026-01-31 |
| A-04 | V-03 / I-03 | session.refresh | claim only | unknown | unknown | unknown | unassigned | none | Request validated evidence; not approved |
| E-02 | V-04 | access and refresh revoked | reviewed record | 2026-01-05 / 2026-01-06 | — | — | Risk reviewer | FICTIONAL-EXIT-E-02 | Predates synthetic exit start; does not establish current closure |
| E-07 | V-05 | data disposition reviewed | reviewed record | 2026-01-14 / 2026-01-15 | — | — | Risk reviewer | FICTIONAL-EXIT-E-07 | Record chronology matches checks; not proof of deletion |

For a real register, add last observation date/source, tenant/environment, independent reviewer identity, affected credential/grant details via **secure authorized references**, evidence scope and version, risk/exception reference, due date, decision rationale, and follow-up owner. Explicitly distinguish `missing`, `claim only`, `reviewed record`, `denied`, and `not applicable` (the last requires documented rationale and independent approval; this lab intentionally has no automatic bypass for it).
