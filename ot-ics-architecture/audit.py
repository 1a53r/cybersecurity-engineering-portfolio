#!/usr/bin/env python3
"""Offline audit of fictional inventory, approved conduits and observed flow summaries.

No packet processing, device access, live networking, firewall configuration or control actions.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import date
import json
from pathlib import Path
from typing import Any


class DataError(ValueError):
    """A malformed configuration or observation cannot be used to infer compliance."""


def strict_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value == "*":
        raise DataError(f"{label} must be a nonempty explicit string (no wildcard)")
    return value


def day(value: Any, label: str, nullable: bool = False) -> date | None:
    if value is None and nullable:
        return None
    if not isinstance(value, str):
        raise DataError(f"{label} must be an ISO date")
    try:
        result = date.fromisoformat(value)
    except ValueError as exc:
        raise DataError(f"{label} must be an ISO date") from exc
    if result.isoformat() != value:
        raise DataError(f"{label} must be YYYY-MM-DD")
    return result


def records(data: dict, name: str) -> list[dict]:
    result = data.get(name)
    if not isinstance(result, list) or any(not isinstance(x, dict) for x in result):
        raise DataError(f"{name} must be a list of objects")
    ids = [strict_text(x.get("id"), f"{name}.id") for x in result]
    if len(ids) != len(set(ids)):
        raise DataError(f"duplicate {name} IDs")
    return result


def flow_key(item: dict) -> tuple[str, str, str]:
    return tuple(strict_text(item.get(k), k) for k in ("source", "destination", "service"))


def validate(data: Any) -> None:
    if not isinstance(data, dict):
        raise DataError("scenario must be an object")
    strict_text(data.get("scenario"), "scenario")
    as_of = day(data.get("as_of"), "as_of")
    zones = data.get("zones")
    if not isinstance(zones, list) or not zones:
        raise DataError("zones must be a nonempty list")
    for zone in zones:
        strict_text(zone, "zone")
    if len(set(zones)) != len(zones) or "protection-island" not in zones:
        raise DataError("zones must be unique and include the isolated protection-island")
    assets, rules, flows = (records(data, n) for n in ("assets", "rules", "flows"))
    by_id = {a["id"]: a for a in assets}
    for a in assets:
        if a.get("zone") not in zones or a.get("criticality") not in ("medium", "high"):
            raise DataError(f"{a['id']}: unknown zone or criticality")
        if a.get("owner") is not None:
            strict_text(a["owner"], "asset owner")
        if a.get("inventory_revision") not in ("verified", "unverified"):
            raise DataError(f"{a['id']}: invalid inventory status")
        if type(a.get("backup_required")) is not bool:
            raise DataError(f"{a['id']}: backup_required must be boolean")
        if a.get("visibility") not in ("boundary-logs", "passive-observation", "offline-record-review", "not-assessed"):
            raise DataError(f"{a['id']}: invalid visibility state")
        if a["zone"] == "protection-island" and a["visibility"] not in ("offline-record-review", "not-assessed"):
            raise DataError("protection-island may only use offline review in this design")
        for field in ("backup_verified_on", "reviewed_on"):
            value = day(a.get(field), field, nullable=True)
            if value and value > as_of:
                raise DataError(f"{a['id']}: future {field}")
    active_keys: set[tuple] = set()
    for rule in rules:
        key = flow_key(rule)
        s, d, _ = key
        if s not in by_id or d not in by_id:
            raise DataError(f"{rule['id']}: unregistered asset in rule")
        sz, dz = by_id[s]["zone"], by_id[d]["zone"]
        if "protection-island" in (sz, dz) or sz == dz:
            raise DataError(f"{rule['id']}: this conduit model forbids protection-island and same-zone rules")
        if key in active_keys:
            raise DataError(f"{rule['id']}: duplicate conduit tuple")
        active_keys.add(key)
        for field in ("owner", "justification", "ticket"):
            strict_text(rule.get(field), f"rule {field}")
        start = day(rule.get("valid_from"), "valid_from")
        if "valid_until" not in rule:
            raise DataError(f"{rule['id']}: valid_until must be explicitly set (use null for standing rule)")
        end = day(rule.get("valid_until"), "valid_until", nullable=True)
        if end is not None and end < start:
            raise DataError(f"{rule['id']}: expiry precedes start")
        if rule["service"] == "approved-maintenance-session" and end is None:
            raise DataError(f"{rule['id']}: maintenance approval requires an expiry date")
    for flow in flows:
        flow_key(flow)
        observed = day(flow.get("observed_on"), "observed_on")
        if observed > as_of:
            raise DataError(f"{flow['id']}: future observation")


def analyze(data: dict) -> dict:
    validate(data)
    as_of = day(data["as_of"], "as_of")
    assets = {a["id"]: a for a in data["assets"]}
    rules = {flow_key(r): r for r in data["rules"]}
    findings = []
    for f in sorted(data["flows"], key=lambda f: f["id"]):
        s, d, _ = flow_key(f)
        hit = rules.get(flow_key(f))
        output = {"flow_id": f["id"], "source": s, "destination": d, "service": f["service"]}
        if s not in assets or d not in assets:
            status, reason = "REVIEW", "UNKNOWN_ASSET"
        elif assets[s]["zone"] == "protection-island" or assets[d]["zone"] == "protection-island":
            status, reason = "REVIEW", "ISOLATION_CONFLICT"
        elif assets[s]["zone"] == assets[d]["zone"]:
            status, reason = "OUT_OF_SCOPE", "SAME_ZONE_REQUIRES_SEPARATE_REVIEW"
        elif hit is None:
            status, reason = "REVIEW", "NOT_IN_APPROVED_CONDUIT_LIST"
        else:
            observed = day(f["observed_on"], "observed_on")
            start = day(hit["valid_from"], "valid_from")
            end = day(hit["valid_until"], "valid_until", nullable=True)
            if observed < start or (end is not None and observed > end):
                status, reason = "REVIEW", "OUTSIDE_APPROVED_WINDOW"
            else:
                status, reason = "MATCH", "APPROVED_CONDUIT_AT_OBSERVATION"
            output["rule_id"] = hit["id"]
        output.update(status=status, reason=reason)
        findings.append(output)
    inventory_gaps = []
    for a in sorted(data["assets"], key=lambda a: a["id"]):
        issues = []
        if not a.get("owner"):
            issues.append("OWNER_UNASSIGNED")
        if a["inventory_revision"] != "verified":
            issues.append("INVENTORY_UNVERIFIED")
        backup_on = day(a.get("backup_verified_on"), "backup_verified_on", nullable=True)
        if a["backup_required"] and (backup_on is None or (as_of - backup_on).days > 90):
            issues.append("BACKUP_EVIDENCE_MISSING_OR_STALE")
        if a["visibility"] == "not-assessed":
            issues.append("VISIBILITY_NOT_ASSESSED")
        reviewed = day(a.get("reviewed_on"), "reviewed_on", nullable=True)
        if reviewed is None or (as_of - reviewed).days > 90:
            issues.append("ASSET_REVIEW_MISSING_OR_STALE")
        for issue in issues:
            inventory_gaps.append({"asset_id": a["id"], "zone": a["zone"], "criticality": a["criticality"], "finding": issue})
    expired = sorted(r["id"] for r in data["rules"] if r["valid_until"] and day(r["valid_until"], "valid_until") < as_of)
    counts = Counter(f["status"] for f in findings)
    return {
        "scenario": data["scenario"], "as_of": data["as_of"],
        "summary": {"assets": len(assets), "observations": len(findings), "matched": counts["MATCH"],
                    "needs_review": counts["REVIEW"], "out_of_scope": counts["OUT_OF_SCOPE"],
                    "inventory_gaps": len(inventory_gaps), "expired_rules": len(expired)},
        "flow_results": findings, "inventory_gaps": inventory_gaps, "expired_rule_ids": expired,
        "interpretation": "MATCH means the synthetic record agrees with the documented tuple and window, not authorization, actual enforcement, or safety certification. REVIEW requires owner validation; never make automatic changes to OT."
    }


def render(report: dict) -> str:
    lines = [f"# OT conduit and inventory audit — {report['as_of']}", "", report["scenario"], "", "Summary:"]
    lines.extend(f"  {key}: {value}" for key, value in report["summary"].items())
    lines += ["", "Flow observations:"]
    lines.extend(f"  {f['flow_id']}: {f['status']} | {f['source']} -> {f['destination']} | {f['service']} | {f['reason']}" for f in report["flow_results"])
    lines += ["", "Inventory evidence gaps:"]
    lines.extend(f"  {g['asset_id']} ({g['zone']}, {g['criticality']}): {g['finding']}" for g in report["inventory_gaps"])
    lines += ["", "Expired approval rules: " + (", ".join(report["expired_rule_ids"]) or "none"), "", report["interpretation"]]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", type=Path, default=Path(__file__).with_name("scenario.json"))
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args()
    try:
        report = analyze(json.loads(args.scenario.read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Audit input invalid: {exc}\n")
    print(json.dumps(report, indent=2, sort_keys=True) if args.format == "json" else render(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
