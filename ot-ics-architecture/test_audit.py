"""Independent expected outcomes and input validation regression tests."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from audit import DataError, analyze, validate

HERE = Path(__file__).resolve().parent
EXPECTED = {
    "F-001": ("MATCH", "APPROVED_CONDUIT_AT_OBSERVATION"),
    "F-002": ("MATCH", "APPROVED_CONDUIT_AT_OBSERVATION"),
    "F-003": ("MATCH", "APPROVED_CONDUIT_AT_OBSERVATION"),
    "F-004": ("MATCH", "APPROVED_CONDUIT_AT_OBSERVATION"),
    "F-005": ("REVIEW", "OUTSIDE_APPROVED_WINDOW"),
    "F-006": ("REVIEW", "NOT_IN_APPROVED_CONDUIT_LIST"),
    "F-007": ("REVIEW", "NOT_IN_APPROVED_CONDUIT_LIST"),
    "F-008": ("REVIEW", "ISOLATION_CONFLICT"),
    "F-009": ("REVIEW", "UNKNOWN_ASSET"),
    "F-010": ("OUT_OF_SCOPE", "SAME_ZONE_REQUIRES_SEPARATE_REVIEW"),
    "F-011": ("REVIEW", "NOT_IN_APPROVED_CONDUIT_LIST"),
}


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((HERE / "scenario.json").read_text(encoding="utf-8"))

    def test_all_flow_decisions(self):
        results = analyze(self.data)["flow_results"]
        self.assertEqual({x["flow_id"]: (x["status"], x["reason"]) for x in results}, EXPECTED)

    def test_summary_and_expiration(self):
        result = analyze(self.data)
        self.assertEqual(result["summary"], {"assets": 8, "observations": 11, "matched": 4, "needs_review": 6,
                                           "out_of_scope": 1, "inventory_gaps": 6, "expired_rules": 1})
        self.assertEqual(result["expired_rule_ids"], ["C-04"])

    def test_inventory_gap_expected_outcomes(self):
        findings = analyze(self.data)["inventory_gaps"]
        self.assertEqual({(g["asset_id"], g["finding"]) for g in findings}, {
            ("cell-controller", "OWNER_UNASSIGNED"), ("cell-controller", "INVENTORY_UNVERIFIED"),
            ("cell-controller", "BACKUP_EVIDENCE_MISSING_OR_STALE"), ("cell-controller", "VISIBILITY_NOT_ASSESSED"),
            ("cell-controller", "ASSET_REVIEW_MISSING_OR_STALE"), ("supervisory-historian", "BACKUP_EVIDENCE_MISSING_OR_STALE")
        })

    def test_maint_window_bounds_and_expired_date(self):
        f = self.data["flows"][3]
        for day, status in [("2026-11-19", "REVIEW"), ("2026-11-20", "MATCH"), ("2026-11-24", "MATCH"), ("2026-11-25", "REVIEW")]:
            with self.subTest(day=day):
                f["observed_on"] = day
                result = analyze(self.data)["flow_results"][3]
                self.assertEqual(result["status"], status)

    def test_reversed_flow_is_not_implicitly_allowed(self):
        f = self.data["flows"][0]
        f["source"], f["destination"] = f["destination"], f["source"]
        self.assertEqual(analyze(self.data)["flow_results"][0]["reason"], "NOT_IN_APPROVED_CONDUIT_LIST")

    def test_unapproved_service_on_approved_pair(self):
        self.data["flows"][0]["service"] = "unclassified-traffic"
        self.assertEqual(analyze(self.data)["flow_results"][0]["reason"], "NOT_IN_APPROVED_CONDUIT_LIST")

    def test_protected_island_cannot_be_added_to_allowlist(self):
        self.data["rules"][0]["destination"] = "protective-system"
        with self.assertRaisesRegex(DataError, "protection-island"):
            validate(self.data)

    def test_maintenance_rule_requires_expiry(self):
        self.data["rules"][3]["valid_until"] = None
        with self.assertRaisesRegex(DataError, "requires an expiry"):
            analyze(self.data)

    def test_missing_or_duplicate_rule_rejected(self):
        incomplete = copy.deepcopy(self.data)
        del incomplete["rules"][0]["valid_until"]
        with self.assertRaisesRegex(DataError, "explicitly set"):
            analyze(incomplete)
        dup = copy.deepcopy(self.data["rules"][0]); dup["id"] = "C-99"
        self.data["rules"].append(dup)
        with self.assertRaisesRegex(DataError, "duplicate conduit tuple"):
            analyze(self.data)

    def test_unknown_asset_in_rule_is_invalid_but_unknown_observation_requires_review(self):
        self.assertEqual(analyze(self.data)["flow_results"][8]["reason"], "UNKNOWN_ASSET")
        self.data["rules"][0]["source"] = "not-in-inventory"
        with self.assertRaisesRegex(DataError, "unregistered asset"):
            analyze(self.data)

    def test_future_observations_rejected(self):
        self.data["flows"][0]["observed_on"] = "2026-12-02"
        with self.assertRaisesRegex(DataError, "future observation"):
            analyze(self.data)

    def test_unapproved_visibility_mode_on_protection_island_rejected(self):
        self.data["assets"][-1]["visibility"] = "passive-observation"
        with self.assertRaisesRegex(DataError, "only use offline review"):
            analyze(self.data)

    def test_cli_deterministic_report_and_error(self):
        cmd = [sys.executable, str(HERE / "audit.py"), "--format", "json"]
        first = subprocess.run(cmd, check=True, capture_output=True, text=True)
        second = subprocess.run(cmd, check=True, capture_output=True, text=True)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(json.loads(first.stdout), analyze(self.data))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "malformed.json"
            path.write_text("{}", encoding="utf-8")
            bad = subprocess.run(cmd + ["--scenario", str(path)], capture_output=True, text=True)
            self.assertEqual(bad.returncode, 2)
            self.assertIn("Audit input invalid", bad.stderr)
            self.assertEqual(bad.stdout, "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
