# Engineering journey & evidence

**From customer-facing cybersecurity response in 2016 to security engineering, operational leadership, and human-governed AI**

I began pursuing cybersecurity in 2016, during the emergence of the Mirai IoT botnet. I was part of a SWAT response effort identifying affected customers and working with them to clear infections. A reboot could remove an original Mirai infection from volatile memory, but it did not address the underlying exposure or prevent reinfection. That experience remains a useful reminder: clearing a symptom is different from resolving the cause. [Contemporary research on Mirai's behavior](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis) provides the technical context; this is my own account of my response work, not a claim to have discovered or stopped the botnet.

Over the following years, my focus grew from hands-on engineering and investigation to detection quality, operational reliability, risk-based decisions, service accountability, and security leadership. Those perspectives are the foundation of this portfolio. I use AI to accelerate implementation, research, testing and documentation while keeping the problem definition, security constraints, verification, and consequential decisions under human ownership.

The public repositories were assembled and released in December 2026 from selected private work, sanitized retrospectives, and newly authored demonstrations. The dates below distinguish when a project or experience occurred from when its public artifacts were created. I do not claim that every lab was developed in 2016, that all implementation was manually authored, or that synthetic test results are production outcomes.

## Selected milestones

| Period | Work and decisions | Evidence available for review |
| --- | --- | --- |
| 2016 | Began pursuing cybersecurity; worked on customer-facing Mirai infection response as part of a SWAT effort. | Personal career account; public historical research supports the technical context. Customer and operational records remain private. |
| 2016–2026 | Developed engineering and decision-making experience across security operations, detection/response, access controls, infrastructure, and governance. | This career period is context for the portfolio, not the age of its public source code. |
| 2022 | Technical reviewer for the first edition of *Hack the Cybersecurity Interview* (Packt Publishing). | Credited by name in the book’s “About the reviewers” section; [publisher’s first-edition listing](https://www.packtpub.com/en-us/product/hack-the-cybersecurity-interview-9781801816632) (ISBN 9781801816632). |
| October 2025 | Developed a private desktop budgeting prototype. Later recovered and adapted its design into a public, local-first application with synthetic data. | [Steward Finance](https://github.com/1a53r/steward-finance) documents the original prototype and what was excluded during publication. |
| November 2026 | Built and iterated on a private local AI orchestration lab. Documented task delegation, supervised communications, independent review, recovery procedures and the decision to keep unverified unattended automation disabled. | [Local AI Infrastructure & Orchestration case study](local-ai-orchestration/README.md); contemporaneous private project reports recorded a supervised message/receipt exercise on November 25 and continuity/recovery review on November 28. These are reported historical observations, not an independent audit of the private environment. |
| December 30, 2026 | Published the initial defensive labs, added evidence-led DFIR/MSSP/OT examples, then expanded to nine runnable labs with broader regression coverage. | [Initial defensive labs commit](https://github.com/1a53r/cybersecurity-engineering-portfolio/commit/1b3bb6ef063018b11b16adc3673b5da59f4f64d7), [v1.0.0](https://github.com/1a53r/cybersecurity-engineering-portfolio/releases/tag/v1.0.0), [v1.1.0](https://github.com/1a53r/cybersecurity-engineering-portfolio/releases/tag/v1.1.0), and [verification summary](VERIFICATION.md). |
| December 30, 2026 | Published an independently written agent authorization assessment and the sanitized finance prototype; added prompt templates and clarified public/private provenance. | [AI assessment v1.0.0](https://github.com/1a53r/ai-agent-security-assessment/releases/tag/v1.0.0), [Steward Finance publication commit](https://github.com/1a53r/steward-finance/commit/548e49284a921dd272f7c7cf6a9f6e7488023517), [prompt library](ai-security/prompt-library.md). |

This is a selective history, not an exhaustive career timeline or a reconstructed Git commit history. Private repositories, employer and customer data, credentials, logs, infrastructure details, and unrelated projects are not published.

## Engineering judgment in practice

These are design decisions that can be inspected and exercised in the public work. The reasoning matters as much as the code.

| Problem | Decision and tradeoff | Evidence to inspect |
| --- | --- | --- |
| An alert looks suspicious, but a benign retry can resemble compromise. | Separate detection from verdict. Normalize event time, retain evidence IDs, test both positive and benign cases, and document coverage assumptions. | [Detection engineering contract and tests](detection-engineering/README.md) |
| A service-level figure appears healthy despite pending cases or missing timestamps. | Define eligibility and denominators explicitly; show backlog and unknown information rather than hiding them in an aggregate score. | [SOC & MSSP dashboard](soc-mssp-dashboard/README.md) |
| A historical event timeline appears convincing, but the source artifacts might be incomplete or modified. | Verify artifact hashes and lengths before parsing; retain provenance, distinguish observations from hypotheses, stop on integrity failure. A hash is not independent source authentication. | [DFIR investigation workflow](dfir-endpoint-investigation/README.md) |
| Replaying an input batch can duplicate events and distort correlations. | Make ingestion replay-safe; treat conflicting event identifiers as a review condition and use explicit correlation queries. An offline SQLite demo does not establish distributed reliability. | [Mini SIEM replay exercise](cloud-native-mini-siem/README.md) |
| A model can produce a plausible proposal or claim an action succeeded without authority or proof. | Separate model output from authorization; require independent policy checks, scoped approvals, and matching execution evidence. Use controlled synthetic negative cases. | [AI SOC triage lab](ai-security/README.md) and [AI agent control assessment](https://github.com/1a53r/ai-agent-security-assessment) |
| A diagnostic cannot query a control from a restricted context. | Report uncertainty rather than claim a security failure, and avoid granting elevated rights just to make a check green. | [Historical local AI case study](local-ai-orchestration/README.md) |
| An integration says access has been removed, but the evidence is incomplete. | Reconcile declared scopes, observed grants, approval records and exit evidence; missing evidence remains a review finding, not proof of compliance. | [Vendor risk toolkit](saas-vendor-risk-toolkit/README.md) |

### An iteration that changed a decision

During the November 2026 private local AI initiative, independent review returned a **conditional** result. Rather than treating a successful task handoff as approval for unrestricted automation, the project reports documented remaining isolation and recovery questions and kept deferred workers inactive. The follow-up was a continuity review and recovery runbook, not an assertion that recovery had been rehearsed or proved.

This is a historical design decision from the private personal lab, supported by dated project reports. The public [case study](local-ai-orchestration/README.md) describes the decision pattern and limitations; the original operational records are intentionally not included. It is a concrete example of why a successful implementation test is not the same as permission to deploy.

## Reproduce and inspect the evidence

The public code is designed to be independently reviewable without employer credentials, a live SIEM, cloud tokens, or private data.

| Public artifact | Verified evidence at publication |
| --- | --- |
| Cybersecurity Engineering Portfolio | Nine runnable labs, [118 test methods](VERIFICATION.md) passing in the documented December 30 verification. Release commit [ab21ad6](https://github.com/1a53r/cybersecurity-engineering-portfolio/commit/ab21ad6f91c36743a1d490d4462d1e60a7257034) passed [GitHub Actions on Python 3.10 and 3.12](https://github.com/1a53r/cybersecurity-engineering-portfolio/actions/runs/52704110314). |
| AI Agent Security Assessment | 15 scripted scenarios, intentionally permissive comparison passing 3/15 and constrained design passing 15/15; 22 test methods. Release commit [2a76fbc](https://github.com/1a53r/ai-agent-security-assessment/commit/2a76fbc045ee1637593b918d721b9b9720327627) passed [GitHub Actions on Python 3.10 and 3.12](https://github.com/1a53r/ai-agent-security-assessment/actions/runs/52704134280). |
| Steward Finance | Sanitized, local-first prototype; eight local tests passed at publication and the [finance core CI workflow succeeded](https://github.com/1a53r/steward-finance/actions/runs/52809658118). |

From the portfolio root:

```sh
python -B run_all.py
python -B run_all.py --tests-only
```

Inspect the module-level READMEs, fixtures, expected outcomes and unit tests. The [public commit history](https://github.com/1a53r/cybersecurity-engineering-portfolio/commits/main/) shows the actual publication sequence. CI links above identify the checked release commits, rather than implying a historical test run covers every later change.

All figures above are synthetic lab or test results. They do not establish real-world detection coverage, employer outcomes, production readiness or regulatory compliance.

## What I look for before calling work complete

- **Evidence:** Can someone trace the claim to a test, observation, reproducible output or independently verified result?
- **Boundaries:** Does the design keep authority and sensitive data outside the untrusted model or input?
- **Failure behavior:** What happens when inputs are incomplete, malformed, contradictory, or an external dependency is unavailable?
- **Tradeoffs:** What does the design improve, what remains unverified, and what would need to change before broader use?
- **Accountability:** Can a reviewer rerun the test and understand why a change was approved, deferred or rejected?

## Next steps and honest open work

I plan to grow the portfolio through substantive iterations rather than artificial commit activity:

- Extend the synthetic SIEM replay and failure-case test matrix with additional documented input boundaries.
- Expand the agent assessment with independently defined, repeated evaluations of authorized local test models, keeping deterministic policy tests separate from model-behavior results.
- Add a representative recovery rehearsal using a disposable environment, documenting actual restore evidence, delays and unresolved dependencies.

These are planned areas for further work, not completed features. I will record what was changed, the verification performed, and the limitations when each is implemented.

[Back to portfolio](README.md) · [Verification summary](VERIFICATION.md) · [AI engineering prompt library](ai-security/prompt-library.md)
