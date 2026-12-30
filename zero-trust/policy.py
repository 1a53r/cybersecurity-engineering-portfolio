#!/usr/bin/env python3
"""Offline example policy decision point (PDP), not a production enforcement system."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


class PolicyError(ValueError):
    """A policy is malformed; stop rather than risk a permissive decision."""


def is_nonnegative_int(value: Any) -> bool:
    return type(value) is int and value >= 0


def validate_policy(policy: Any) -> None:
    if not isinstance(policy, dict) or not isinstance(policy.get("version"), str):
        raise PolicyError("version must be a string")
    resources = policy.get("resources")
    if not isinstance(resources, dict) or not resources:
        raise PolicyError("resources must be a nonempty object")
    for resource, entry in resources.items():
        if not isinstance(resource, str) or not isinstance(entry, dict) or not isinstance(entry.get("site"), str):
            raise PolicyError("resource and site must be strings")
        actions = entry.get("actions")
        if not isinstance(actions, dict) or not actions:
            raise PolicyError("resource actions must be a nonempty object")
        for action, rule in actions.items():
            if not isinstance(action, str) or not isinstance(rule, dict):
                raise PolicyError("action and rule must be an object mapping")
            roles = rule.get("roles")
            if not isinstance(roles, list) or not roles or not all(isinstance(r, str) and r for r in roles):
                raise PolicyError("roles must be a nonempty string list")
            for age in ("max_auth_age_minutes", "max_posture_age_minutes"):
                if not is_nonnegative_int(rule.get(age)):
                    raise PolicyError(f"{age} must be a nonnegative integer")
            if type(rule.get("approval_required")) is not bool:
                raise PolicyError("approval_required must be a boolean")


def evaluate(policy: dict, request: Any) -> dict[str, Any]:
    """Evaluate synthetic, normalized claims. Unrecognized actions fail closed."""
    # Validate at the CLI boundary; if imported, callers must validate policy once first.
    request_id = request.get("id") if isinstance(request, dict) else None
    if not isinstance(request_id, str) or len(request_id) > 80:
        request_id = "invalid-request-id"
    base = {"request_id": request_id, "policy_version": policy["version"]}

    def decision(reason: str, allow: bool = False) -> dict[str, Any]:
        return {**base, "decision": "ALLOW" if allow else "DENY", "reason": reason}

    if not isinstance(request, dict) or request_id == "invalid-request-id":
        return decision("INVALID_REQUEST")
    resource, action = request.get("resource"), request.get("action")
    subject, device, session = request.get("subject"), request.get("device"), request.get("session")
    if not all(isinstance(v, dict) for v in (subject, device, session)):
        return decision("MISSING_CLAIMS")
    if not isinstance(resource, str) or not isinstance(action, str):
        return decision("INVALID_REQUEST")
    if not all(isinstance(subject.get(k), str) and subject.get(k) for k in ("role", "site", "status")):
        return decision("MISSING_CLAIMS")
    bool_claims = ((device, "managed"), (device, "compliant"), (session, "identity_verified"),
                   (session, "phishing_resistant_mfa"), (session, "approval_valid"))
    if not all(type(obj.get(key)) is bool for obj, key in bool_claims):
        return decision("MISSING_CLAIMS")
    if not is_nonnegative_int(device.get("posture_age_minutes")) or not is_nonnegative_int(session.get("auth_age_minutes")):
        return decision("INVALID_CLAIMS")
    if session.get("risk") not in ("low", "elevated", "high"):
        return decision("INVALID_CLAIMS")
    rule_resource = policy["resources"].get(resource)
    if not rule_resource:
        return decision("UNKNOWN_RESOURCE")
    rule = rule_resource["actions"].get(action)
    if not rule:
        return decision("ACTION_NOT_GRANTED")
    if subject["status"] != "active" or not session["identity_verified"]:
        return decision("IDENTITY_INVALID")
    if subject["role"] not in rule["roles"]:
        return decision("ROLE_NOT_GRANTED")
    if subject["site"] != rule_resource["site"]:
        return decision("SITE_SCOPE_MISMATCH")
    if not session["phishing_resistant_mfa"]:
        return decision("MFA_REQUIRED")
    if session["risk"] != "low":
        return decision("RISK_REVIEW_REQUIRED")
    if not device["managed"] or not device["compliant"]:
        return decision("DEVICE_NOT_TRUSTED")
    if device["posture_age_minutes"] > rule["max_posture_age_minutes"]:
        return decision("STALE_DEVICE_POSTURE")
    if session["auth_age_minutes"] > rule["max_auth_age_minutes"]:
        return decision("REAUTH_REQUIRED")
    if rule["approval_required"] and not session["approval_valid"]:
        return decision("APPROVAL_REQUIRED")
    return decision("POLICY_MATCH", allow=True)


def load_policy(path: Path) -> dict:
    policy = json.loads(path.read_text(encoding="utf-8"))
    validate_policy(policy)
    return policy


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, default=Path(__file__).with_name("policy.json"))
    parser.add_argument("--requests", type=Path, default=Path(__file__).with_name("requests.jsonl"))
    args = parser.parse_args()
    try:
        policy = load_policy(args.policy)
        with args.requests.open(encoding="utf-8") as records:
            for line in records:
                if not line.strip():
                    continue
                try:
                    request = json.loads(line)
                except json.JSONDecodeError:
                    request = None
                print(json.dumps(evaluate(policy, request), sort_keys=True))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Policy/input error: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
