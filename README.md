# Cybersecurity Engineering Portfolio

**Author:** Louis Maldonado · [ORCID iD: 0009-0004-7708-6356](https://orcid.org/0009-0004-7708-6356)

[![Portfolio tests](https://github.com/1a53r/cybersecurity-engineering-portfolio/actions/workflows/portfolio-tests.yml/badge.svg?branch=main)](https://github.com/1a53r/cybersecurity-engineering-portfolio/actions/workflows/portfolio-tests.yml)

**Security operations leadership · Detection and response · Zero Trust · AI security · OT/ICS**

A collection of practical, offline labs exploring the overlap between hands-on security engineering and running a security program. Each lab includes a reproducible example, implementation decisions, and limitations to consider before applying anything in production.

> **Scope:** These nine runnable labs are AI-assisted demonstrations using synthetic data. They do not connect to real security platforms, execute enforcement actions, or claim production outcomes. The local AI orchestration case study is a separate, sanitized account of a personal lab. No employer information or private configuration is included.

## Engineering journey & evidence

I began pursuing cybersecurity in 2016, including customer-facing Mirai botnet response with a SWAT team. Over the following years, I developed my approach to engineering, investigation, security operations and decision-making. This portfolio makes those principles reviewable through AI-assisted synthetic labs and documented private-project retrospectives.

**[Read my engineering journey and evidence](ENGINEERING_JOURNEY.md)** — dated milestones, selected design decisions and tradeoffs, reproducible test and CI results, and honest open work. Public publication dates are kept distinct from my career history and the origins of individual private projects.

## Private-to-public migration

My engineering work started in private repositories and personal lab environments before being curated for public review. This portfolio is a sanitized public collection: selected documentation and design patterns were migrated, and runnable examples were independently (re)created with synthetic fixtures where directly publishing private material was not appropriate. Public release dates mark publication, not necessarily when the underlying work began. The private repositories, original operational configuration, logs, secrets, credentials and employer material remain outside this public collection.

## SOC & MSSP dashboard preview

[![Synthetic SOC and MSSP performance snapshot](soc-mssp-dashboard/dashboard-preview.svg)](soc-mssp-dashboard/README.md)

## Explore the cybersecurity labs

### Security operations & detection

| Lab | What it demonstrates | Review |
| --- | --- | --- |
| SOC & MSSP Performance Dashboard | Executive reporting, service-level performance, response times, coverage, overdue cases and accountability | [Open dashboard lab](soc-mssp-dashboard/README.md) |
| Detection Engineering | Detection-as-code, synthetic telemetry, alert quality, analyst triage and regression tests | [Open lab](detection-engineering/README.md) |
| Cloud-Native Mini SIEM | SQL correlation, normalized synthetic logs, replay-safe ingestion and deployment safeguards | [Open lab](cloud-native-mini-siem/README.md) |
| Digital Forensics & Incident Response | Evidence integrity, UTC timeline reconstruction, endpoint investigation and decision gates | [Open lab](dfir-endpoint-investigation/README.md) |

### Architecture, governance & assurance

| Lab | What it demonstrates | Review |
| --- | --- | --- |
| Zero Trust | Access-policy decisions, least privilege, device and identity signals, staged rollout | [Open lab](zero-trust/README.md) |
| OT/ICS Security Architecture | Zones and conduits, inventory gaps, passive policy review, safety and availability | [Open lab](ot-ics-architecture/README.md) |
| DMARC Analysis & Automation | Aggregate XML reports, SPF/DKIM alignment, deduplication and review-ready CSV reporting | [Open lab](dmarc-analysis/README.md) |
| SaaS Security & Vendor Risk | Least-privilege scope review, approval evidence, vendor exit controls and prioritization | [Open lab](saas-vendor-risk-toolkit/README.md) |

### AI security

| Lab | What it demonstrates | Review |
| --- | --- | --- |
| AI Security | Constrained SOC triage, a simulated model, structured validation, human approval and audit evidence | [Open lab](ai-security/README.md) |

**[AI Engineering Prompt Library](ai-security/prompt-library.md)** — eight reusable, model-agnostic templates covering scoped delegation, architecture review, SOC triage, detection quality, agent authorization, executive risk reporting, local/cloud routing and verification. Includes input boundaries, review criteria and a lightweight evaluation rubric; templates are newly written public examples, not private operational prompts.

## Related project: AI Agent Security Assessment

[AI Agent Security Assessment Lab](https://github.com/1a53r/ai-agent-security-assessment) is a separate offline, synthetic project comparing deliberately permissive and least-privilege mock agents across 15 scripted security test scenarios. The examples evaluate control enforcement, not real model behavior or production security.

## Related infrastructure & AI engineering case study

[Local AI Infrastructure & Orchestration](local-ai-orchestration/README.md) is a separate personal infrastructure build-out focused on local inference, workflow routing, host hardening, operational monitoring, and supervised multi-agent collaboration. Security hardening is a supporting discipline rather than the sole objective. This case study is distinct from the nine runnable cybersecurity labs.

## Run locally

Prerequisites: Python 3.10+ (tested with the version recorded in [VERIFICATION.md](VERIFICATION.md)). No third-party packages, external accounts, credentials, or internet are required.

```text
python run_all.py
```

The runner launches each lab in its own directory and runs its tests. Use `python run_all.py --tests-only` to skip sample output. Each lab's README documents individual commands, output interpretation and limitations. Passing tests evaluates the synthetic cases and policy contracts, not production readiness or certification.

## Design principles

- **Program leadership:** use explicit service targets and denominators; examine backlog, missing data and exceptions rather than relying on a single aggregate score. Assign owners and track improvements.
- **Detection and investigations:** tune against benign activity, preserve evidence integrity, separate observations from hypotheses, and regress changes before release.
- **Access and OT security:** base decisions on identity, posture and resource sensitivity; respect operational safety, availability and change approval when reviewing industrial boundaries.
- **AI safety:** keep model output advisory; enforce validation and authorization outside the model; require human approval and preserve audit evidence.

### Faith and stewardship

My faith in the Father and the teachings of His Son shape how I approach technology and leadership. I see protecting entrusted resources, telling the truth about results, exercising sound judgment, and serving others as responsibilities of stewardship (Luke 16:10; Proverbs 11:3; Colossians 3:23).

In practice, that means building with least privilege, respecting privacy, verifying before claiming success, and keeping people accountable for consequential decisions. These are personal convictions; the technical work is intended to be useful to everyone.

These small demonstrations do not replace enterprise integrations, operational testing, change management, threat modeling, or business validation.

## References

- [MITRE ATT&CK](https://attack.mitre.org/resources/)
- [Microsoft Sentinel scheduled analytics rules](https://learn.microsoft.com/azure/sentinel/scheduled-rules-overview)
- [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework)
- [NIST SP 800-61 Rev. 3 — Incident Response Recommendations](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [NIST SP 800-86 — Forensic Techniques in Incident Response](https://csrc.nist.gov/pubs/sp/800/86/final)
- [NIST SP 800-207 — Zero Trust Architecture](https://doi.org/10.6028/NIST.SP.800-207)
- [NIST SP 800-82 Rev. 3 — Guide to Operational Technology Security](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework)
- [NIST AI 600-1 — Generative AI Profile](https://doi.org/10.6028/NIST.AI.600-1)

References inform the design choices; these examples do not imply endorsement, certification, or formal compliance.
