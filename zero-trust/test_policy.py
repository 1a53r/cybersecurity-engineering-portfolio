"""Regression tests: fixed expected outcomes from design, not evaluator-generated labels."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from policy import PolicyError, evaluate, load_policy, validate_policy

HERE = Path(__file__).resolve().parent
EXPECTED = {
    "site-a-read": ("ALLOW", "POLICY_MATCH"),
    "cross-site-denied": ("DENY", "SITE_SCOPE_MISMATCH"),
    "site-b-read": ("ALLOW", "POLICY_MATCH"),
    "unmanaged-device": ("DENY", "DEVICE_NOT_TRUSTED"),
    "stale-posture": ("DENY", "STALE_DEVICE_POSTURE"),
    "elevated-risk": ("DENY", "RISK_REVIEW_REQUIRED"),
    "non-phishing-resistant-mfa": ("DENY", "MFA_REQUIRED"),
    "identity-disabled": ("DENY", "IDENTITY_INVALID"),
    "site-a-update": ("ALLOW", "POLICY_MATCH"),
    "stale-auth-update": ("DENY", "REAUTH_REQUIRED"),
    "finance-role-denied": ("DENY", "ROLE_NOT_GRANTED"),
    "finance-read": ("ALLOW", "POLICY_MATCH"),
    "security-query": ("ALLOW", "POLICY_MATCH"),
    "network-read": ("ALLOW", "POLICY_MATCH"),
    "network-change-no-approval": ("DENY", "APPROVAL_REQUIRED"),
    "network-change-fresh-approval": ("ALLOW", "POLICY_MATCH"),
    "vendor-approved": ("ALLOW", "POLICY_MATCH"),
    "vendor-no-approval": ("DENY", "APPROVAL_REQUIRED"),
    "vendor-forbidden-change": ("DENY", "ROLE_NOT_GRANTED"),
    "unknown-resource": ("DENY", "UNKNOWN_RESOURCE"),
    "undefined-action": ("DENY", "ACTION_NOT_GRANTED"),
    "invalid-age": ("DENY", "INVALID_CLAIMS"),
    "missing-claim": ("DENY", "MISSING_CLAIMS"),
}


class PolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy(HERE / "policy.json")
        cls.fixtures = [json.loads(line) for line in (HERE / "requests.jsonl").read_text().splitlines()]

    def test_all_fixture_decisions(self):
        self.assertEqual({x['id'] for x in self.fixtures}, set(EXPECTED))
        for req in self.fixtures:
            with self.subTest(case=req["id"]):
                result = evaluate(self.policy, req)
                self.assertEqual((result["decision"], result["reason"]), EXPECTED[req["id"]])
                self.assertEqual(result["policy_version"], self.policy["version"])

    def test_cli_default_fixtures(self):
        result = subprocess.run([sys.executable, str(HERE / "policy.py")], capture_output=True, text=True, check=True)
        records = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(len(records), len(EXPECTED))
        self.assertEqual({r["request_id"]: (r["decision"], r["reason"]) for r in records}, EXPECTED)

    def test_freshness_boundaries(self):
        req = copy.deepcopy(self.fixtures[0])
        req["session"]["auth_age_minutes"] = 60
        req["device"]["posture_age_minutes"] = 30
        self.assertEqual(evaluate(self.policy, req)["decision"], "ALLOW")
        req["session"]["auth_age_minutes"] = 61
        self.assertEqual(evaluate(self.policy, req)["reason"], "REAUTH_REQUIRED")
        req["session"]["auth_age_minutes"] = 60
        req["device"]["posture_age_minutes"] = 31
        self.assertEqual(evaluate(self.policy, req)["reason"], "STALE_DEVICE_POSTURE")

    def test_boolean_and_wrong_type_claims_fail_closed(self):
        for key, value, expected in [
            ("identity_verified", "true", "MISSING_CLAIMS"),
            ("auth_age_minutes", True, "INVALID_CLAIMS"),
            ("risk", "unknown", "INVALID_CLAIMS"),
        ]:
            with self.subTest(key=key):
                req = copy.deepcopy(self.fixtures[0])
                req["session"][key] = value
                self.assertEqual(evaluate(self.policy, req)["decision"], "DENY")
                self.assertEqual(evaluate(self.policy, req)["reason"], expected)

    def test_absent_policy_boolean_fails_closed(self):
        bad = copy.deepcopy(self.policy)
        del bad["resources"]["network-policy"]["actions"]["change"]["approval_required"]
        with self.assertRaises(PolicyError):
            validate_policy(bad)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "invalid.json"
            path.write_text(json.dumps(bad))
            result = subprocess.run([sys.executable, str(HERE / "policy.py"), "--policy", str(path)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")

    def test_malformed_records_deny_and_do_not_prevent_later_valid_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "requests.jsonl"
            path.write_text("{malformed\n" + json.dumps(self.fixtures[0]) + "\n")
            result = subprocess.run([sys.executable, str(HERE / "policy.py"), "--requests", str(path)], capture_output=True, text=True, check=True)
            records = [json.loads(line) for line in result.stdout.splitlines()]
            self.assertEqual(records[0]["reason"], "INVALID_REQUEST")
            self.assertEqual(records[1]["decision"], "ALLOW")

    def test_no_raw_claims_in_decision_output(self):
        record = evaluate(self.policy, self.fixtures[0])
        self.assertEqual(set(record), {"request_id", "policy_version", "decision", "reason"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
