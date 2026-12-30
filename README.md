# Cybersecurity Engineering Portfolio

**Detection engineering · Zero Trust architecture · AI-assisted SOC operations**

Three small, reproducible labs demonstrate the overlap between hands-on security engineering, security operations leadership, and governance. Each lab combines an implementation with decisions a security leader would need to explain: what the control protects, when it fails, what evidence is collected, and how to improve it without creating unnecessary operational burden.

> **Scope:** The three runnable labs are AI-assisted and use fictional or synthetic data. They do not connect to security platforms, execute real enforcement actions, or claim production results. The local AI orchestration case study is a separate, sanitized account of a personal lab; no employer information or private configuration is included.

## Explore the labs

| Lab | What it demonstrates | Review |
| --- | --- | --- |
| Detection Engineering | Detection-as-code, synthetic telemetry, alert quality, analyst triage and regression tests | [Open lab](detection-engineering/README.md) |
| Zero Trust | Architecture and access-policy decisions, least privilege, device and identity signals, staged rollout | [Open lab](zero-trust/README.md) |
| AI Security | Constrained SOC triage, a simulated model, structured validation, human approval, audit evidence | [Open lab](ai-security/README.md) |

## Personal AI project

[Local AI Orchestration & Security](local-ai-orchestration/README.md) documents a personal project involving local model hosting, workflow routing, host hardening, monitoring, and supervised collaboration between AI assistants. It includes lessons from diagnostic testing and explains which controls were verified and which remained open.

## Run locally

Prerequisites: Python 3.10+ (tested with the included Python version recorded in the verification report). No third-party packages, external accounts, credentials, or internet are required.

```text
python run_all.py
```

The runner launches each lab in its own directory and runs its tests. Use each lab's README for the individual command line, example input, output interpretation, and production caveats. The test suite evaluates the synthetic examples and policy contracts only; passing tests is not a certification of security or production readiness.

## What a security program owner should take away

- **Detection quality:** instrument the right data sources, define useful alerts and triage context, tune against benign activity, and regress changes before release.
- **Access policy:** base decisions on identity, device posture, resource sensitivity and context; treat network location as insufficient authority.
- **AI safety:** keep model output advisory; enforce schema and authorization outside the model; require human approval and log decisions. Minimize sensitive data and fail closed.
- **Governance in practice:** stage deployment, distinguish lab measures from production KPIs, define responsibilities and exceptions, and retain evidence for audits and control owners.

These are deliberately small demonstrations, not a replacement for the tooling, integrations, change management, threat modeling or business validation required at enterprise scale.

## References

- [MITRE ATT&CK — Get started](https://attack.mitre.org/resources/)
- [Microsoft Sentinel scheduled analytics rules](https://learn.microsoft.com/azure/sentinel/scheduled-rules-overview)
- [NIST SP 800-207 — Zero Trust Architecture](https://doi.org/10.6028/NIST.SP.800-207)
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework)
- [NIST AI 600-1 — Generative AI Profile](https://doi.org/10.6028/NIST.AI.600-1)

These references inform design choices; the examples are original fictional demonstrations and do not imply endorsement, certification, or formal compliance by any organization.

