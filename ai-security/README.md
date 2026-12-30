# AI-assisted SOC triage — policy-gated simulation

**Problem:** Analysts need help prioritizing alerts, but a model may misclassify an event, hallucinate a response, or interpret evidence text as instructions. A model should not inherit the SOC's response privileges.

This original, offline mini-lab demonstrates a security design for a constrained model-assisted triage workflow. Every event, case ID and role is fictional. The adapter is a **deterministic mock**, not a trained model; no LLM service, endpoint, SIEM or ticketing system is connected.

## Architecture

```mermaid
flowchart LR
    A[Synthetic alert JSON] --> B[Strict schema validation]
    B --> C[Data minimization]
    C --> D[Mock model: advisory proposal]
    D --> E[Independent action policy + output schema]
    E --> F{Action permitted?}
    F -->|No or malformed| G[Fail closed]
    F -->|No action needed| H[Record reason]
    F -->|Yes| I[Review candidate + decision digest]
    I --> J{Explicit approval + role check}
    J -->|Denied| G
    J -->|Approved| K[Simulated workflow record only]
    B -. audit event .-> L[Hash-linked audit ledger]
    E -. audit event .-> L
    J -. audit event .-> L
    K -. audit event .-> L
```

| Control | Implementation |
| --- | --- |
| Trust boundary | Alert data is validated; free-form alert notes are excluded from model inputs and output logs. |
| Least privilege | The mock model receives only event type, severity and signal count. It has no tools, keys, network or execution privileges. |
| Output validation | Exact model-response fields, typed confidence, and policy-approved action and reason. Unsupported action or adapter failure results in denial. |
| Human approval | A decision identifier binds the evidence hash, proposed action, rationale, confidence and policy version. The approval must specify that exact identifier. |
| Separation of duties | The fictional lead role may simulate escalation or queue review. The analyst role may simulate queue review only. |
| Integrity and traceability | Deterministic ordered events linked by SHA-256; retained hashes expose modifications to the returned ledger. |
| Privacy | Only synthetic, structured evidence, case IDs, hashes and role labels appear in the audit output. |

**Important:** the demonstration's role table is a local simulation, not authentication. Anyone running it can supply a fictional approver ID. The SHA-256 chain is unsigned and is not durable or tamper-proof against someone able to replace the entire ledger.

## Reusable AI engineering prompts

The [AI Engineering Prompt Library](prompt-library.md) includes practical templates for synthetic SOC triage, scoped delegation, agent control review and independent verification. These templates complement this offline lab; the lab does not execute prompts against a real model. Prompt wording never replaces external policy enforcement.

## Run locally

Requires Python 3.10+; no packages or credentials needed. From this module directory:

```bash
python triage.py triage fixtures/endpoint.json
python triage.py triage fixtures/identity.json
python triage.py triage fixtures/benign.json
python -m unittest -v
```

The high-severity example returns `status: pending_approval` with a decision identifier and **no actions**. Copy its `decision.decision_id` from the JSON into the following command (do not paste the example placeholder literally):

```bash
python triage.py approve fixtures/endpoint.json --decision-id DECISION_ID --approver lab-lead
```

Approved example returns `status: simulated` and a synthetic escalation record. Try the same identifier with `--approver lab-analyst`: denial with exit code 1 and no action. Change the input note or identifier and approval must also fail. The medium-severity identity case allows the fictional analyst role to simulate queue review; the low-severity case requires no action.

The CLI prints structured JSON to stdout. It never calls a real endpoint or performs a state-changing security action. The approved record exists only in the returned output, not a ticketing system.

## What the tests prove

The automated suite validates human approval gating, role restrictions, evidence binding, output schema, excluded untrusted notes, tamper detection, provider failure, validation of malformed alert fields and duplicate or oversized JSON, non-actionable events, medium-severity review and the CLI success/denial path. The suite uses synthetic fixtures only.

## Production considerations

| Risk / limitation | Recommended production enhancement |
| --- | --- |
| Forged or corrupted upstream telemetry | Authenticate the ingestion path, verify source identity, normalize signals, and preserve evidence provenance before trusting classification. |
| A malicious or mistaken model recommends an unsafe action | Treat all provider outputs as untrusted; constrain to action allowlists and enforce an independent policy engine. |
| Alert note contains prompt injection or sensitive data | Omit nonessential free text; where needed, redact and isolate it, test adversarial inputs, and disable provider tool rights. |
| Caller can impersonate a demo approver | Bind approvals to identity-provider-authenticated users and signed decision records with expiry. |
| Decision replay or duplicate requests | Issue one-time approval tokens, use durable idempotency keys, enforce expiration and revocation. |
| Audit chain can be replaced as a whole | Store signed events in append-only centralized logging with retention and access controls. |
| Confidence is not calibrated | Measure false-negative and false-positive rates against a representative labeled dataset; never treat model confidence as authorization. |
| Model or policy outage | Fail closed and route affected alerts to the standard manual SOC process; monitor queue age and availability. |

Track case latency, analyst override rate, model rejection rate, policy-denied actions and audit completeness during a controlled rollout. Set acceptance criteria from your own SOC baseline and risk tolerance, rather than claiming this synthetic lab demonstrates production efficacy.

This portfolio lab is AI-assisted and designed for review and validation before public use.
