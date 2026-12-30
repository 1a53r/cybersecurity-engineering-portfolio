#!/usr/bin/env python3
"""Offline synthetic SaaS integration and offboarding evidence review tool."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import date
import json
from pathlib import Path
from typing import Any

CLASSES = {name: rank for rank, name in enumerate(("public", "internal", "confidential", "restricted"))}
RISKS = {"read", "write", "admin", "persistent"}
APPROVAL_MAX_AGE = 90  # illustrative, not a framework requirement
EXIT_REQUIREMENTS = {
    "application_disabled": "P1",
    "access_and_refresh_revoked": "P1",
    "credential_retirement": "P1",
    "data_disposition_reviewed": "P2",
}


class DataError(ValueError):
    """Input is malformed or ambiguous; do not generate an assurance report."""


def string(value: Any, name: str, optional: bool = False) -> str | None:
    if optional and value is None:
        return None
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise DataError(f"{name} must be a nonempty, trimmed string")
    return value


def choice(value: Any, options, name: str, optional: bool = False) -> str | None:
    if optional and value is None:
        return None
    value = string(value, name)
    if value not in options:
        raise DataError(f"{name} is not recognized: {value}")
    return value


def day(value: Any, name: str, optional: bool = False) -> date | None:
    if optional and value is None:
        return None
    text = string(value, name)
    try:
        result = date.fromisoformat(text)
    except ValueError as exc:
        raise DataError(f"{name} must be YYYY-MM-DD") from exc
    if result.isoformat() != text:
        raise DataError(f"{name} must be YYYY-MM-DD")
    return result


def date_not_future(value: Any, name: str, as_of: date, optional: bool = False) -> date | None:
    result = day(value, name, optional=optional)
    if result and result > as_of:
        raise DataError(f"{name} cannot be after as_of")
    return result


def rows(data: dict, key: str) -> list[dict]:
    value = data.get(key)
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise DataError(f"{key} must be a list of objects")
    ids = [string(item.get("id"), f"{key}.id") for item in value]
    if len(set(ids)) != len(ids):
        raise DataError(f"duplicate IDs in {key}")
    return value


def scopes(value: Any, name: str) -> set[str]:
    if not isinstance(value, list):
        raise DataError(f"{name} must be a list")
    checked = [string(x, name) for x in value]
    if len(checked) != len(set(checked)):
        raise DataError(f"duplicate scope in {name}")
    return set(checked)


def validate(data: Any) -> None:
    if not isinstance(data, dict):
        raise DataError("scenario must be an object")
    string(data.get("scenario"), "scenario")
    as_of = day(data.get("as_of"), "as_of")
    catalog_rows, vendor_rows, integration_rows, approval_rows, exit_rows = (
        rows(data, k) for k in ("scope_catalog", "vendors", "integrations", "approvals", "exit_evidence")
    )
    catalog = {x["id"]: x for x in catalog_rows}
    for value in catalog.values():
        choice(value.get("capability"), RISKS, "scope capability")
        string(value.get("description"), "scope description")
    vendors = {x["id"]: x for x in vendor_rows}
    for v in vendors.values():
        string(v.get("owner_role"), "vendor owner_role")
        choice(v.get("maximum_data_class"), CLASSES, "vendor maximum_data_class")
        state = choice(v.get("lifecycle"), ("active", "offboarding", "offboarded"), "vendor lifecycle")
        started = date_not_future(v.get("offboarding_started_on"), "offboarding_started_on", as_of, optional=True)
        closed = date_not_future(v.get("closure_claimed_on"), "closure_claimed_on", as_of, optional=True)
        if state == "active" and (started or closed):
            raise DataError(f"{v['id']}: active vendor has exit dates")
        if state in ("offboarding", "offboarded") and not started:
            raise DataError(f"{v['id']}: exit start required")
        if state == "offboarded" and (not closed or closed < started):
            raise DataError(f"{v['id']}: claimed closure must be on/after exit start")
        if state == "offboarding" and closed:
            raise DataError(f"{v['id']}: cannot claim closure while offboarding")
    integrations = {x["id"]: x for x in integration_rows}
    for i in integrations.values():
        if string(i.get("vendor_id"), "integration vendor_id") not in vendors:
            raise DataError(f"{i['id']}: unknown vendor")
        choice(i.get("state"), ("enabled", "disabled"), "integration state")
        string(i.get("purpose"), "integration purpose")
        choice(i.get("data_class"), CLASSES, "integration data_class")
        scopes(i.get("required_scopes"), "required_scopes")
        scopes(i.get("granted_scopes"), "granted_scopes")
    keys: set[tuple] = set()
    for a in approval_rows:
        integ = string(a.get("integration_id"), "approval integration_id")
        if integ not in integrations:
            raise DataError(f"{a['id']}: unknown integration")
        scope = string(a.get("scope"), "approval scope")
        if (integ, scope) in keys:
            raise DataError(f"{a['id']}: duplicate approval for integration and scope")
        keys.add((integ, scope))
        choice(a.get("decision"), ("approved", "denied", "claim_only"), "approval decision")
        for f in ("reviewer_role", "artifact_ref"):
            string(a.get(f), f"approval {f}", optional=True)
        reviewed = date_not_future(a.get("reviewed_on"), "approval reviewed_on", as_of, optional=True)
        expires = day(a.get("expires_on"), "approval expires_on", optional=True)
        if reviewed and expires and expires < reviewed:
            raise DataError(f"{a['id']}: approval expiration precedes review")
        choice(a.get("authorized_data_class"), CLASSES, "approval data class", optional=True)
    keys = set()
    for e in exit_rows:
        vid = string(e.get("vendor_id"), "exit evidence vendor_id")
        if vid not in vendors:
            raise DataError(f"{e['id']}: unknown vendor")
        if vendors[vid]["lifecycle"] == "active":
            raise DataError(f"{e['id']}: exit evidence for active vendor")
        check = choice(e.get("check"), EXIT_REQUIREMENTS, "exit check")
        if (vid, check) in keys:
            raise DataError(f"{e['id']}: duplicate exit evidence for vendor and check")
        keys.add((vid, check))
        choice(e.get("state"), ("reviewed_record", "claim_only", "incomplete"), "exit evidence state")
        for f in ("reviewer_role", "artifact_ref"):
            string(e.get(f), f"exit evidence {f}", optional=True)
        observed = date_not_future(e.get("completed_on"), "exit completed_on", as_of, optional=True)
        reviewed = date_not_future(e.get("reviewed_on"), "exit reviewed_on", as_of, optional=True)
        if observed and reviewed and reviewed < observed:
            raise DataError(f"{e['id']}: exit evidence reviewed before completion")


def approval_issue(approval: dict | None, actual_class: str, as_of: date) -> str | None:
    if approval is None:
        return "APPROVAL_MISSING"
    if approval["decision"] != "approved":
        return "APPROVAL_NOT_DOCUMENTED"
    required = ("reviewer_role", "artifact_ref", "reviewed_on", "expires_on", "authorized_data_class")
    if any(not approval.get(f) for f in required):
        return "APPROVAL_EVIDENCE_INCOMPLETE"
    if day(approval["expires_on"], "expires_on") < as_of:
        return "APPROVAL_EXPIRED"
    if (as_of - day(approval["reviewed_on"], "reviewed_on")).days > APPROVAL_MAX_AGE:
        return "APPROVAL_STALE"
    if CLASSES[actual_class] > CLASSES[approval["authorized_data_class"]]:
        return "APPROVAL_DATA_CLASS_EXCEEDED"
    return None


def exit_issue(e: dict | None, started: date, closed: date | None) -> str | None:
    if e is None:
        return "EXIT_EVIDENCE_MISSING"
    if e["state"] != "reviewed_record":
        return "EXIT_EVIDENCE_NOT_REVIEWED"
    if any(not e.get(f) for f in ("reviewer_role", "artifact_ref", "completed_on", "reviewed_on")):
        return "EXIT_EVIDENCE_INCOMPLETE"
    completed = day(e["completed_on"], "completed_on")
    if completed < started:
        return "EXIT_EVIDENCE_PREDATES_START"
    if closed is not None and completed > closed:
        return "EXIT_EVIDENCE_AFTER_CLAIMED_CLOSURE"
    return None


ACTIONS = {
    "UNKNOWN_GRANTED_SCOPE": "Confirm exact provider capability and restrict it until documented; coordinate with service owner.",
    "UNKNOWN_REQUIRED_SCOPE": "Validate requirement and catalog mapping with application owner.",
    "OVERBROAD_GRANT": "Obtain impact assessment then remove unnecessary grants through approved change.",
    "DECLARED_SCOPE_NOT_GRANTED": "Reconcile declared workflow needs; do not add scope without approval.",
    "VENDOR_DATA_CLASS_EXCEEDED": "Pause new data exchange pending data owner and risk review.",
    "APPROVAL_MISSING": "Obtain scope-specific review or remove access through controlled change.",
    "APPROVAL_NOT_DOCUMENTED": "Locate reviewed approval evidence; a claim or denied request is not sufficient.",
    "APPROVAL_EVIDENCE_INCOMPLETE": "Complete reviewer, purpose-linked record, dates and class evidence before reliance.",
    "APPROVAL_EXPIRED": "Review grant and renew evidence only if access is still justified.",
    "APPROVAL_STALE": "Refresh scope and data-owner review; consider grant removal if no longer required.",
    "APPROVAL_DATA_CLASS_EXCEEDED": "Reassess data access and reduce it or obtain authorized approval for actual data class.",
    "EXIT_INTEGRATION_ENABLED": "Verify disablement with named service owner; do not close exit record yet.",
    "EXIT_GRANTS_REMAIN": "Reconcile and revoke access and refresh credentials via reviewed provider process; verify residual access independently.",
    "EXIT_EVIDENCE_MISSING": "Collect and independently review evidence specific to the exit check.",
    "EXIT_EVIDENCE_NOT_REVIEWED": "Replace the unsupported claim with reviewer-validated evidence.",
    "EXIT_EVIDENCE_INCOMPLETE": "Complete dated reviewer and artifact fields.",
    "EXIT_EVIDENCE_PREDATES_START": "Collect evidence specific to this exit, not a prior control check.",
    "EXIT_EVIDENCE_AFTER_CLAIMED_CLOSURE": "Correct closure chronology and obtain evidence-backed approval.",
    "DISABLED_INTEGRATION_GRANTS_REMAIN": "Reconcile residual grants; disabled UI is not proof of token revocation.",
    "VENDOR_HAS_NO_INTEGRATION_RECORDS": "Verify inventory completeness or document absence via owner review.",
}


def analyze(data: dict) -> dict:
    validate(data)
    as_of = day(data["as_of"], "as_of")
    vendors = {x["id"]: x for x in data["vendors"]}
    catalog = {x["id"]: x for x in data["scope_catalog"]}
    approval = {(x["integration_id"], x["scope"]): x for x in data["approvals"]}
    exit_evidence = {(x["vendor_id"], x["check"]): x for x in data["exit_evidence"]}
    findings: list[dict] = []

    def add(priority: str, code: str, vid: str, target: str, detail: str, scope: str | None = None):
        finding = {"priority": priority, "code": code, "vendor_id": vid, "target_id": target,
                   "detail": detail, "owner_role": vendors[vid]["owner_role"], "next_step": ACTIONS[code]}
        if scope is not None:
            finding["scope"] = scope
        findings.append(finding)

    for i in data["integrations"]:
        vid, iid = i["vendor_id"], i["id"]
        v = vendors[vid]
        required, granted = set(i["required_scopes"]), set(i["granted_scopes"])
        exiting = v["lifecycle"] != "active"
        if exiting:
            if i["state"] != "disabled":
                add("P1", "EXIT_INTEGRATION_ENABLED", vid, iid, "Recorded integration remains enabled during/after vendor exit.")
            if granted:
                add("P1", "EXIT_GRANTS_REMAIN", vid, iid, f"{len(granted)} granted scope(s) remain recorded.")
        elif i["state"] == "disabled" and granted:
            add("P1", "DISABLED_INTEGRATION_GRANTS_REMAIN", vid, iid, "Recorded disabled integration retains privileges.")
        # Review declarations and grants for active use; exit reviews still flag unknown residual grants.
        for scope in sorted(granted):
            if scope not in catalog:
                add("P1", "UNKNOWN_GRANTED_SCOPE", vid, iid, "Granted scope absent from catalog.", scope)
        if exiting or i["state"] == "disabled":
            continue
        if CLASSES[i["data_class"]] > CLASSES[v["maximum_data_class"]]:
            add("P1", "VENDOR_DATA_CLASS_EXCEEDED", vid, iid, f"Use is {i['data_class']}; recorded vendor ceiling is {v['maximum_data_class']}.")
        for scope in sorted(required - catalog.keys()):
            add("P2", "UNKNOWN_REQUIRED_SCOPE", vid, iid, "Declared requirement absent from catalog.", scope)
        for scope in sorted(required - granted):
            add("P3", "DECLARED_SCOPE_NOT_GRANTED", vid, iid, "Declared capability not present in recorded grants.", scope)
        for scope in sorted(granted & catalog.keys()):
            priority = "P1" if catalog[scope]["capability"] in {"admin", "persistent", "write"} or i["data_class"] in {"confidential", "restricted"} else "P2"
            if scope not in required:
                add(priority, "OVERBROAD_GRANT", vid, iid, "Known scope exceeds declared requirements.", scope)
            issue = approval_issue(approval.get((iid, scope)), i["data_class"], as_of)
            if issue:
                evidence = approval.get((iid, scope))
                detail = f"Review status: {issue}; evidence ID: {evidence['id'] if evidence else 'none'}."
                add("P1" if issue == "APPROVAL_DATA_CLASS_EXCEEDED" else priority, issue, vid, iid, detail, scope)

    for v in data["vendors"]:
        vid = v["id"]
        if not any(i["vendor_id"] == vid for i in data["integrations"]):
            add("P2", "VENDOR_HAS_NO_INTEGRATION_RECORDS", vid, vid, "Vendor inventory contains no integration records; absence is not proof of zero access.")
        if v["lifecycle"] == "active":
            continue
        start = day(v["offboarding_started_on"], "offboarding_started_on")
        closed = day(v.get("closure_claimed_on"), "closure_claimed_on", optional=True)
        for check, priority in EXIT_REQUIREMENTS.items():
            e = exit_evidence.get((vid, check))
            issue = exit_issue(e, start, closed)
            if issue:
                add(priority, issue, vid, check, f"Evidence ID: {e['id'] if e else 'none'}.")

    findings.sort(key=lambda f: (f["priority"], f["vendor_id"], f["target_id"], f["code"], f.get("scope", "")))
    summaries = []
    for vid, v in sorted(vendors.items()):
        count = sum(f["vendor_id"] == vid for f in findings)
        if count:
            status = "REVIEW_REQUIRED"
        elif v["lifecycle"] == "offboarded":
            status = "EXIT_RECORDS_CONSISTENT_WITH_CHECKS"
        elif v["lifecycle"] == "offboarding":
            status = "EXIT_IN_PROGRESS"
        else:
            status = "RECORDS_CONSISTENT_WITH_CHECKS"
        summaries.append({"vendor_id": vid, "lifecycle": v["lifecycle"], "status": status, "findings": count})
    priority_counts = Counter(f["priority"] for f in findings)
    return {"scenario": data["scenario"], "as_of": data["as_of"], "summary": {
                "vendors": len(vendors), "integrations": len(data["integrations"]), "findings": len(findings),
                "P1": priority_counts["P1"], "P2": priority_counts["P2"], "P3": priority_counts["P3"]},
            "vendor_status": summaries, "findings": findings,
            "interpretation": "Offline checks of fictional records only. Consistency is not proof of security, actual revocation, effective access, or compliance. Priority is review sequencing, not measured vulnerability severity. No changes are executed."}


def render(report: dict) -> str:
    lines = [f"# SaaS vendor risk review — {report['as_of']}", report["scenario"], "", "Summary:"]
    lines.extend(f"  {k}: {v}" for k, v in report["summary"].items())
    lines.extend(["", "Vendor status:"])
    lines.extend(f"  {v['vendor_id']} | {v['lifecycle']} | {v['status']} | {v['findings']} findings" for v in report["vendor_status"])
    lines.extend(["", "Remediation queue (review only):"])
    for f in report["findings"]:
        scope = f" ({f['scope']})" if "scope" in f else ""
        lines.append(f"  {f['priority']} | {f['vendor_id']} / {f['target_id']}{scope} | {f['code']}: {f['next_step']}")
    lines.extend(["", report["interpretation"]])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", type=Path, default=Path(__file__).with_name("scenario.json"))
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args()
    try:
        report = analyze(json.loads(args.scenario.read_text(encoding="utf-8")))
    except (ValueError, OSError) as exc:
        parser.exit(2, f"Invalid review input: {exc}\n")
    print(json.dumps(report, indent=2, sort_keys=True) if args.format == "json" else render(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
