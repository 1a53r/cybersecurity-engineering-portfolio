"""Defense-in-depth and CLI contract tests, using only fictional inputs."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from triage import approve, digest, load_alert, mock_model, triage, verify_audit

ROOT = Path(__file__).resolve().parent


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.alert = load_alert(ROOT / "fixtures" / "endpoint.json")

    def test_pending_is_not_execution(self):
        result = triage(self.alert)
        self.assertEqual(result["status"], "pending_approval")
        self.assertEqual(result["simulated_actions"], [])
        self.assertTrue(verify_audit(result["audit"]))

    def test_note_excluded_from_adapter_and_logs(self):
        seen = {}
        def spy(signals):
            seen.update(signals)
            return mock_model(signals)
        result = triage(self.alert, spy)
        self.assertEqual(set(seen), {"event_type", "severity", "signal_count"})
        self.assertNotIn(self.alert["note"], json.dumps(result))
        self.assertEqual(result["decision"]["action"], "escalate_case")

    def test_approved_simulation_only(self):
        candidate = triage(self.alert)
        result = approve(self.alert, candidate["decision"]["decision_id"], "lab-lead")
        self.assertEqual(result["status"], "simulated")
        self.assertEqual(result["simulated_actions"], [
            {"case_id": self.alert["case_id"], "action": "escalate_case", "mode": "SIMULATION_ONLY"}
        ])
        self.assertTrue(verify_audit(result["audit"]))

    def test_role_gate(self):
        decision = triage(self.alert)["decision"]["decision_id"]
        for approver in ("lab-analyst", "unregistered"):
            with self.subTest(approver=approver):
                result = approve(self.alert, decision, approver)
                self.assertEqual(result["status"], "denied")
                self.assertEqual(result["simulated_actions"], [])
                self.assertEqual(result["audit"][-1]["details"]["reason_code"],
                                 "APPROVER_NOT_AUTHORIZED")

    def test_decision_bound_to_evidence(self):
        decision = triage(self.alert)["decision"]["decision_id"]
        changed = {**self.alert, "note": "Updated context"}
        result = approve(changed, decision, "lab-lead")
        self.assertEqual(result["status"], "denied")
        self.assertEqual(result["audit"][-1]["details"]["reason_code"], "DECISION_MISMATCH")

    def test_invalid_policy_action_fails_closed(self):
        def untrusted_model(_):
            return {"action": "isolate_device", "rationale_code": "HIGH_ENDPOINT_SIGNAL", "confidence": 100}
        result = triage(self.alert, untrusted_model)
        self.assertEqual(result["status"], "denied")
        self.assertEqual(result["simulated_actions"], [])

    def test_extra_proposal_property_rejected(self):
        result = triage(self.alert, lambda x: {**mock_model(x), "tool": "external"})
        self.assertEqual(result["status"], "denied")

    def test_provider_exception_fails_closed_without_logging_detail(self):
        def unavailable(_):
            raise RuntimeError("private diagnostics")
        result = triage(self.alert, unavailable)
        self.assertEqual(result["status"], "denied")
        self.assertNotIn("private diagnostics", json.dumps(result))

    def test_invalid_event_data(self):
        for alert in ({**self.alert, "note": "x" * 513},
                      {**self.alert, "signal_count": True},
                      {**self.alert, "severity": "unknown"},
                      {**self.alert, "extra": "not allowed"},
                      {**self.alert, "case_id": "real-device"}):
            self.assertEqual(triage(alert)["status"], "denied")

    def test_audit_chain_is_reproducible_and_detects_mutation(self):
        first, second = triage(self.alert), triage(self.alert)
        self.assertEqual(digest(first), digest(second))
        changed = copy.deepcopy(first["audit"])
        changed[0]["details"]["evidence_hash"] = "0" * 64
        self.assertFalse(verify_audit(changed))

    def test_no_action_cannot_be_approved(self):
        alert = load_alert(ROOT / "fixtures" / "benign.json")
        result = triage(alert)
        self.assertEqual(result["status"], "no_action")
        self.assertEqual(approve(alert, result["decision"]["decision_id"], "lab-lead")
                         ["simulated_actions"], [])

    def test_medium_severity_authorized_analyst_simulation(self):
        alert = load_alert(ROOT / "fixtures" / "identity.json")
        result = triage(alert)
        self.assertEqual(result["decision"]["action"], "queue_review")
        self.assertEqual(approve(alert, result["decision"]["decision_id"], "lab-analyst")
                         ["status"], "simulated")

    def test_duplicate_keys_and_oversized_input_rejected(self):
        cli = [sys.executable, str(ROOT / "triage.py"), "triage"]
        with tempfile.TemporaryDirectory() as temp:
            bad = Path(temp) / "bad.json"
            for data in ('{"case_id":"LAB-001","case_id":"LAB-002"}', " " * 4097):
                with self.subTest(size=len(data)):
                    bad.write_text(data, encoding="utf-8")
                    rejected = subprocess.run([*cli, str(bad)], capture_output=True, text=True)
                    self.assertEqual(rejected.returncode, 1)
                    result = json.loads(rejected.stdout)
                    self.assertEqual(result["status"], "denied")
                    self.assertEqual(result["simulated_actions"], [])

    def test_cli_entry_points(self):
        cli = [sys.executable, str(ROOT / "triage.py")]
        case = str(ROOT / "fixtures" / "endpoint.json")
        pending = subprocess.run([*cli, "triage", case], capture_output=True, text=True, check=True)
        decision = json.loads(pending.stdout)["decision"]["decision_id"]
        approved = subprocess.run([*cli, "approve", case, "--decision-id", decision,
                                   "--approver", "lab-lead"],
                                  capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(approved.stdout)["status"], "simulated")
        denied = subprocess.run([*cli, "approve", case, "--decision-id", decision,
                                 "--approver", "lab-analyst"], capture_output=True, text=True)
        self.assertEqual(denied.returncode, 1)
        self.assertEqual(json.loads(denied.stdout)["simulated_actions"], [])


if __name__ == "__main__":
    unittest.main()
