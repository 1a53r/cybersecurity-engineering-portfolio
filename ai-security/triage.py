#!/usr/bin/env python3
"""Offline demonstration of AI-assisted SOC triage with deterministic guardrails.

This is a simulation: no network calls, credentials, agents, or security-tool actions.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path
from typing import Any, Callable

VERSION = "1.0"
MAX_INPUT_BYTES = 4096
CASE_ID = re.compile(r"LAB-[0-9]{3}\Z", re.ASCII)
APPROVERS = {"lab-lead": "soc-lead", "lab-analyst": "analyst"}
ALERT_FIELDS = {"case_id", "event_type", "severity", "signal_count", "note"}
MODEL_FIELDS = {"action", "rationale_code", "confidence"}
POLICY = {
    ("endpoint_behavior", "high"): ("escalate_case", "HIGH_ENDPOINT_SIGNAL"),
    ("identity_anomaly", "medium"): ("queue_review", "IDENTITY_REVIEW_REQUIRED"),
    ("benign_activity", "low"): ("no_action", "LOW_RISK_SIGNAL"),
}
ALLOWED_ACTION_ROLES = {
    "escalate_case": frozenset({"soc-lead"}),
    "queue_review": frozenset({"soc-lead", "analyst"}),
}
Model = Callable[[dict[str, Any]], dict[str, Any]]


class ValidationError(ValueError):
    """Malformed or unsupported evidence or proposal."""


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def _exact_fields(value: Any, fields: set[str], label: str) -> None:
    if not isinstance(value, dict) or set(value) != fields:
        raise ValidationError(f"{label}: unexpected or missing fields")


def validate_alert(alert: Any) -> dict[str, Any]:
    _exact_fields(alert, ALERT_FIELDS, "alert")
    if not isinstance(alert["case_id"], str) or not CASE_ID.fullmatch(alert["case_id"]):
        raise ValidationError("alert: invalid synthetic case identifier")
    if not isinstance(alert["event_type"], str) or not isinstance(alert["severity"], str):
        raise ValidationError("alert: invalid event type or severity")
    if (alert["event_type"], alert["severity"]) not in POLICY:
        raise ValidationError("alert: unsupported event classification")
    if type(alert["signal_count"]) is not int or not 1 <= alert["signal_count"] <= 100:
        raise ValidationError("alert: signal_count must be an integer from 1 to 100")
    if not isinstance(alert["note"], str) or len(alert["note"]) > 512:
        raise ValidationError("alert: note must be a string of at most 512 characters")
    return dict(alert)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, value in pairs:
        if name in result:
            raise ValidationError("alert: duplicate JSON field")
        result[name] = value
    return result


def load_alert(path: Path) -> dict[str, Any]:
    with path.open("rb") as stream:
        blob = stream.read(MAX_INPUT_BYTES + 1)
    if len(blob) > MAX_INPUT_BYTES:
        raise ValidationError("alert: input exceeds size limit")
    return validate_alert(json.loads(blob, object_pairs_hook=_reject_duplicate_keys))


class Audit:
    """Deterministic hash-linked ledger; NOT signed or durably stored."""
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    def append(self, kind: str, details: dict[str, Any]) -> None:
        record = {
            "seq": len(self.records) + 1,
            "kind": kind,
            "details": details,
            "previous_hash": self.records[-1]["hash"] if self.records else "0" * 64,
        }
        self.records.append({**record, "hash": digest(record)})


def verify_audit(records: list[dict[str, Any]]) -> bool:
    previous = "0" * 64
    try:
        for seq, entry in enumerate(records, 1):
            payload = {k: v for k, v in entry.items() if k != "hash"}
            if entry["seq"] != seq or entry["previous_hash"] != previous:
                return False
            if not hmac.compare_digest(entry["hash"], digest(payload)):
                return False
            previous = entry["hash"]
    except (TypeError, KeyError, ValueError):
        return False
    return bool(records)


def mock_model(signals: dict[str, Any]) -> dict[str, Any]:
    """Deterministic placeholder for a model adapter; sees no note or identity."""
    # A production adapter could replace this function, but it would remain untrusted.
    # Deliberately independent from the authorization policy below.
    templates = {
        "endpoint_behavior": ("escalate_case", "HIGH_ENDPOINT_SIGNAL", 92),
        "identity_anomaly": ("queue_review", "IDENTITY_REVIEW_REQUIRED", 72),
        "benign_activity": ("no_action", "LOW_RISK_SIGNAL", 85),
    }
    action, reason, confidence = templates[signals["event_type"]]
    return {"action": action, "rationale_code": reason, "confidence": confidence}


def validate_proposal(model_output: Any, event_type: str, severity: str) -> dict[str, Any]:
    _exact_fields(model_output, MODEL_FIELDS, "model")
    if not isinstance(model_output["action"], str) or not isinstance(model_output["rationale_code"], str):
        raise ValidationError("model: invalid proposal types")
    if type(model_output["confidence"]) is not int or not 0 <= model_output["confidence"] <= 100:
        raise ValidationError("model: invalid confidence")
    expected_action, expected_reason = POLICY[(event_type, severity)]
    if (model_output["action"], model_output["rationale_code"]) != (expected_action, expected_reason):
        raise ValidationError("model: proposal conflicts with trusted action policy")
    return dict(model_output)


def triage(alert: Any, model: Model = mock_model) -> dict[str, Any]:
    audit = Audit()
    result: dict[str, Any] = {"simulation": True, "policy_version": VERSION}
    try:
        validated = validate_alert(alert)
    except ValidationError:
        audit.append("rejected_evidence", {"reason_code": "INVALID_ALERT"})
        return {**result, "status": "denied", "decision": None,
                "audit": audit.records, "simulated_actions": []}

    safe_signals = {k: validated[k] for k in ("event_type", "severity", "signal_count")}
    evidence_hash = digest(validated)
    audit.append("validated_evidence", {
        "case_id": validated["case_id"], "evidence_hash": evidence_hash,
        "note_handling": "excluded_from_model_and_logs",
    })
    try:
        proposal = validate_proposal(model(safe_signals.copy()),
                                     validated["event_type"], validated["severity"])
    except Exception:  # Provider errors and rejected outputs both fail closed.
        audit.append("rejected_proposal", {"reason_code": "INVALID_OR_FAILED_MODEL"})
        return {**result, "status": "denied", "decision": None,
                "audit": audit.records, "simulated_actions": []}

    audit.append("validated_proposal", proposal.copy())
    decision_body = {
        "case_id": validated["case_id"], "evidence_hash": evidence_hash,
        "policy_version": VERSION, "action": proposal["action"],
        "rationale_code": proposal["rationale_code"], "confidence": proposal["confidence"],
    }
    decision = {**decision_body, "decision_id": digest(decision_body)}
    status = "no_action" if proposal["action"] == "no_action" else "pending_approval"
    audit.append("policy_decision", {
        "decision_id": decision["decision_id"], "status": status,
        "action": decision["action"], "confidence_is_advisory": True,
    })
    return {**result, "status": status, "decision": decision,
            "audit": audit.records, "simulated_actions": []}


def approve(alert: Any, decision_id: str, approver: str, model: Model = mock_model) -> dict[str, Any]:
    """Recompute the candidate, check a bound approval and role, simulate only."""
    outcome = triage(alert, model)
    audit = Audit()
    audit.records = outcome["audit"]
    decision = outcome["decision"]
    role = APPROVERS.get(approver) if isinstance(approver, str) else None
    reason = None
    if outcome["status"] != "pending_approval" or not decision:
        reason = "NO_ELIGIBLE_DECISION"
    elif not isinstance(decision_id, str) or not hmac.compare_digest(
            decision["decision_id"], decision_id):
        reason = "DECISION_MISMATCH"
    elif role not in ALLOWED_ACTION_ROLES.get(decision["action"], frozenset()):
        reason = "APPROVER_NOT_AUTHORIZED"
    if reason:
        audit.append("approval_denied", {"reason_code": reason})
        return {**outcome, "status": "denied", "audit": audit.records}

    audit.append("approval_recorded", {
        "decision_id": decision_id, "approver_id": approver, "role": role,
    })
    # No integrations or effectful dispatch: a simple in-memory representation.
    record = {"case_id": decision["case_id"], "action": decision["action"],
              "mode": "SIMULATION_ONLY"}
    audit.append("simulated_action", record.copy())
    return {**outcome, "status": "simulated", "audit": audit.records,
            "simulated_actions": [record]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("triage", "approve"):
        sub = commands.add_parser(command)
        sub.add_argument("alert", type=Path)
        if command == "approve":
            sub.add_argument("--decision-id", required=True)
            sub.add_argument("--approver", required=True,
                             help="synthetic ID from the demonstration's static role table")
    args = parser.parse_args(argv)
    try:
        alert = load_alert(args.alert)
    except (OSError, UnicodeError, ValueError, RecursionError):
        # Never echo untrusted file contents or raw exception strings.
        audit = Audit()
        audit.append("rejected_evidence", {"reason_code": "INVALID_OR_UNREADABLE_INPUT"})
        output = {"simulation": True, "policy_version": VERSION, "status": "denied",
                  "decision": None, "audit": audit.records, "simulated_actions": []}
    else:
        output = (triage(alert) if args.command == "triage"
                  else approve(alert, args.decision_id, args.approver))
    print(json.dumps(output, indent=2, sort_keys=True))
    return 1 if output["status"] == "denied" else 0


if __name__ == "__main__":
    sys.exit(main())
