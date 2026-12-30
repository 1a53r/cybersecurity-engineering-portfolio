"""Regression tests for independently specified synthetic policy expectations."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from datetime import date

from toolkit import DataError, analyze, approval_issue, exit_issue, validate

HERE = Path(__file__).resolve().parent
AS_OF = date(2026, 1, 31)
EXPECTED = {
    ("V-02", "I-02", "APPROVAL_EXPIRED", "ledger.read"),
    ("V-02", "I-02", "APPROVAL_MISSING", "ledger.admin"),
    ("V-02", "I-02", "OVERBROAD_GRANT", "ledger.admin"),
    ("V-02", "I-02", "UNKNOWN_GRANTED_SCOPE", "unregistered.scope"),
    ("V-02", "I-02", "VENDOR_DATA_CLASS_EXCEEDED", None),
    ("V-02", "I-02", "DECLARED_SCOPE_NOT_GRANTED", "summary.read"),
    ("V-03", "I-03", "APPROVAL_NOT_DOCUMENTED", "session.refresh"),
    ("V-03", "I-03", "APPROVAL_STALE", "ledger.write"),
    ("V-03", "I-03", "UNKNOWN_REQUIRED_SCOPE", "unregistered.required"),
    ("V-03", "I-03", "DECLARED_SCOPE_NOT_GRANTED", "unregistered.required"),
    ("V-04", "I-04", "EXIT_GRANTS_REMAIN", None),
    ("V-04", "I-04", "EXIT_INTEGRATION_ENABLED", None),
    ("V-04", "access_and_refresh_revoked", "EXIT_EVIDENCE_PREDATES_START", None),
    ("V-04", "application_disabled", "EXIT_EVIDENCE_NOT_REVIEWED", None),
    ("V-04", "credential_retirement", "EXIT_EVIDENCE_MISSING", None),
    ("V-04", "data_disposition_reviewed", "EXIT_EVIDENCE_AFTER_CLAIMED_CLOSURE", None),
}


class ToolkitTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((HERE / "scenario.json").read_text(encoding="utf-8"))

    @staticmethod
    def keys(report):
        return {(f["vendor_id"], f["target_id"], f["code"], f.get("scope")) for f in report["findings"]}

    def test_fixture_outcomes_and_priority_counts(self):
        report = analyze(self.data)
        self.assertEqual(self.keys(report), EXPECTED)
        self.assertEqual(report["summary"], {"vendors": 5, "integrations": 5, "findings": 16, "P1": 12, "P2": 2, "P3": 2})
        self.assertEqual([x["priority"] for x in report["findings"]], sorted(x["priority"] for x in report["findings"]))

    def test_least_privilege_and_right_sized_grants(self):
        report = analyze(self.data)
        self.assertEqual(report["vendor_status"][0]["status"], "RECORDS_CONSISTENT_WITH_CHECKS")
        self.data["integrations"][0]["granted_scopes"].append("ledger.admin")
        result = self.keys(analyze(self.data))
        self.assertIn(("V-01", "I-01", "OVERBROAD_GRANT", "ledger.admin"), result)
        self.assertIn(("V-01", "I-01", "APPROVAL_MISSING", "ledger.admin"), result)

    def test_exact_approval_expiration_and_age_boundary(self):
        evidence = self.data["approvals"][0]
        self.assertEqual((AS_OF - date.fromisoformat(evidence["reviewed_on"])).days, 90)
        self.assertIsNone(approval_issue(evidence, "internal", AS_OF))
        evidence["expires_on"] = "2026-01-30"
        self.assertEqual(approval_issue(evidence, "internal", AS_OF), "APPROVAL_EXPIRED")
        evidence["expires_on"] = "2026-02-28"
        evidence["reviewed_on"] = "2025-11-01"
        self.assertEqual(approval_issue(evidence, "internal", AS_OF), "APPROVAL_STALE")

    def test_missing_approval_evidence_not_treated_as_valid(self):
        evidence = self.data["approvals"][0]
        self.assertEqual(approval_issue(None, "internal", AS_OF), "APPROVAL_MISSING")
        for field in ("reviewer_role", "artifact_ref", "reviewed_on", "expires_on", "authorized_data_class"):
            with self.subTest(field=field):
                e = copy.deepcopy(evidence); e[field] = None
                self.assertEqual(approval_issue(e, "internal", AS_OF), "APPROVAL_EVIDENCE_INCOMPLETE")

    def test_unreviewed_or_denied_approval_rejected(self):
        evidence = self.data["approvals"][0]
        for decision in ("claim_only", "denied"):
            with self.subTest(decision=decision):
                evidence["decision"] = decision
                self.assertEqual(approval_issue(evidence, "internal", AS_OF), "APPROVAL_NOT_DOCUMENTED")

    def test_approval_data_class_ceiling(self):
        evidence = self.data["approvals"][0]
        self.assertIsNone(approval_issue(evidence, "public", AS_OF))
        self.assertEqual(approval_issue(evidence, "confidential", AS_OF), "APPROVAL_DATA_CLASS_EXCEEDED")
        self.data["integrations"][0]["data_class"] = "restricted"
        keys = self.keys(analyze(self.data))
        self.assertIn(("V-01", "I-01", "APPROVAL_DATA_CLASS_EXCEEDED", "summary.read"), keys)
        self.assertIn(("V-01", "I-01", "VENDOR_DATA_CLASS_EXCEEDED", None), keys)

    def test_unknown_scope_is_reviewed_not_treated_as_authorized(self):
        self.data["integrations"][0]["required_scopes"].append("unknown.exact")
        self.data["integrations"][0]["granted_scopes"].append("unknown.exact")
        keys = self.keys(analyze(self.data))
        self.assertIn(("V-01", "I-01", "UNKNOWN_GRANTED_SCOPE", "unknown.exact"), keys)
        self.assertIn(("V-01", "I-01", "UNKNOWN_REQUIRED_SCOPE", "unknown.exact"), keys)
        self.assertNotIn(("V-01", "I-01", "OVERBROAD_GRANT", "unknown.exact"), keys)

    def test_exit_false_claim_and_consistent_exit(self):
        result = analyze(self.data)
        statuses = {v["vendor_id"]: v["status"] for v in result["vendor_status"]}
        self.assertEqual(statuses["V-04"], "REVIEW_REQUIRED")
        self.assertEqual(statuses["V-05"], "EXIT_RECORDS_CONSISTENT_WITH_CHECKS")
        self.data["integrations"][4]["granted_scopes"] = ["summary.read"]
        result = analyze(self.data)
        self.assertIn(("V-05", "I-05", "EXIT_GRANTS_REMAIN", None), self.keys(result))
        self.assertEqual(result["vendor_status"][-1]["status"], "REVIEW_REQUIRED")

    def test_exit_evidence_missing_or_claim_only_or_incomplete(self):
        start, end = date(2026, 1, 10), date(2026, 1, 15)
        e = copy.deepcopy(self.data["exit_evidence"][-1])
        self.assertIsNone(exit_issue(e, start, end))
        self.assertEqual(exit_issue(None, start, end), "EXIT_EVIDENCE_MISSING")
        e["state"] = "claim_only"
        self.assertEqual(exit_issue(e, start, end), "EXIT_EVIDENCE_NOT_REVIEWED")
        e["state"] = "reviewed_record"; e["artifact_ref"] = None
        self.assertEqual(exit_issue(e, start, end), "EXIT_EVIDENCE_INCOMPLETE")

    def test_exit_chronology_exact_boundaries(self):
        start, end = date(2026, 1, 10), date(2026, 1, 15)
        e = copy.deepcopy(self.data["exit_evidence"][-1]); e["reviewed_on"] = "2026-01-17"
        for completion in ("2026-01-10", "2026-01-15"):
            e["completed_on"] = completion
            self.assertIsNone(exit_issue(e, start, end))
        e["completed_on"] = "2026-01-09"
        self.assertEqual(exit_issue(e, start, end), "EXIT_EVIDENCE_PREDATES_START")
        e["completed_on"] = "2026-01-16"
        self.assertEqual(exit_issue(e, start, end), "EXIT_EVIDENCE_AFTER_CLAIMED_CLOSURE")

    def test_disabled_active_integration_with_residual_grants(self):
        self.data["integrations"][0]["state"] = "disabled"
        self.assertIn(("V-01", "I-01", "DISABLED_INTEGRATION_GRANTS_REMAIN", None), self.keys(analyze(self.data)))

    def test_missing_inventory_is_not_zero_access(self):
        self.data["integrations"] = [x for x in self.data["integrations"] if x["id"] != "I-01"]
        self.data["approvals"] = [x for x in self.data["approvals"] if x["integration_id"] != "I-01"]
        self.assertIn(("V-01", "V-01", "VENDOR_HAS_NO_INTEGRATION_RECORDS", None), self.keys(analyze(self.data)))

    def test_invalid_input_unknown_vendor_duplicate_scope_or_ambiguous_approval(self):
        for mutator in (
            lambda d: d["integrations"][0].update(vendor_id="unregistered"),
            lambda d: d["integrations"][0]["granted_scopes"].append("summary.read"),
            lambda d: d["approvals"].append(dict(d["approvals"][0], id="A-99")),
        ):
            with self.subTest(mutator=mutator):
                d = copy.deepcopy(self.data); mutator(d)
                with self.assertRaises(DataError):
                    validate(d)

    def test_invalid_types_dates_and_false_lifecycle(self):
        for mutator in (
            lambda d: d["integrations"][0].update(data_class=True),
            lambda d: d["approvals"][0].update(reviewed_on="2026-02-01"),
            lambda d: d["vendors"][-1].update(closure_claimed_on="2026-01-09"),
            lambda d: d["exit_evidence"][-1].update(reviewed_on="2026-01-13"),
        ):
            with self.subTest(mutator=mutator):
                d = copy.deepcopy(self.data); mutator(d)
                with self.assertRaises(DataError):
                    analyze(d)

    def test_cli_json_deterministic_and_invalid_input_fails(self):
        cmd = [sys.executable, str(HERE / "toolkit.py"), "--format", "json"]
        result = subprocess.run(cmd, check=True, text=True, capture_output=True)
        result2 = subprocess.run(cmd, check=True, text=True, capture_output=True)
        self.assertEqual(result.stdout, result2.stdout)
        self.assertEqual(json.loads(result.stdout), analyze(self.data))
        self.assertEqual(result.stdout, (HERE / "sample-report.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(dir=HERE) as temp:
            invalid = Path(temp) / "invalid.json"; invalid.write_text("{}", encoding="utf-8")
            bad = subprocess.run(cmd + ["--scenario", str(invalid)], text=True, capture_output=True)
            self.assertEqual(bad.returncode, 2)
            self.assertEqual(bad.stdout, "")
            self.assertIn("Invalid review input", bad.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
