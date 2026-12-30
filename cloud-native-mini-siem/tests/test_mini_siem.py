import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from mini_siem import BASE, InputError, alerts, connect, ingest, load_batch, report_html, snapshot, to_us, validate


def make_identity(id, time, subject="demo-user", action="grant_role", role="admin",
                  result="success", tenant="demo-tenant-testing"):
    return validate("identity", dict(event_id=id, time=time, tenant=tenant, operator="demo-owner",
                    subject=subject, action=action, role=role, result=result))


def make_control(id, time, actor="demo-user", operation="admin_operation", resource="demo-service",
                 value="config_update", result="success", tenant="demo-tenant-testing"):
    return validate("control", dict(event_id=id, time=time, tenant=tenant, actor=actor,
                    operation=operation, resource=resource, value=value, result=result))


class MiniSiemTests(unittest.TestCase):
    def setUp(self):
        self.con = connect()
        self.addCleanup(self.con.close)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.bundle = Path(self.temp.name) / "data"
        shutil.copytree(BASE / "data", self.bundle)

    def count(self):
        return self.con.execute("SELECT count(*) FROM events").fetchone()[0]

    def test_fixture_correlations_and_replay(self):
        batch = load_batch(self.bundle)
        first = ingest(self.con, batch)
        self.assertEqual(first, {"received": 28, "inserted": 27, "duplicates": 1})
        result = snapshot(self.con, first)
        self.assertEqual(result["events_by_source"], {"control": 13, "gateway": 4, "identity": 5, "storage": 5})
        evidence = [(a["rule_id"], a["anchor_id"], a["companion_id"]) for a in result["alerts"]]
        self.assertEqual(evidence, [("SQL-001", "I01", "C01"), ("SQL-002", "C08", "S03"),
                                    ("SQL-003", "C11", "G02")])
        rebuilt = snapshot(self.con, ingest(self.con, list(reversed(batch))))
        self.assertEqual(rebuilt["batch"], {"received": 28, "inserted": 0, "duplicates": 28})
        self.assertEqual(rebuilt["alerts"], result["alerts"])
        self.assertEqual(rebuilt["events"], result["events"])

    def test_conflict_rolls_back_entire_batch(self):
        ingest(self.con, load_batch(self.bundle))
        new = make_control("CNEW", "2026-09-12T16:00:00Z")
        changed = make_identity("I01", "2026-09-12T13:00:00Z", role="viewer")
        with self.assertRaisesRegex(InputError, "conflicting replay"):
            ingest(self.con, [new, changed])
        self.assertEqual(self.count(), 27)
        self.assertIsNone(self.con.execute("SELECT 1 FROM raw_events WHERE event_id='CNEW'").fetchone())

    def test_identity_correlations_require_same_tenant_and_strict_event_time(self):
        grant = make_identity("1", "2026-09-12T10:00:00Z")
        ties = make_control("2", "2026-09-12T06:00:00-04:00")
        before = make_control("3", "2026-09-12T09:59:59Z")
        other = make_control("4", "2026-09-12T10:05:00Z", tenant="demo-tenant-other")
        ingest(self.con, [grant, ties, before, other])
        self.assertEqual(alerts(self.con), [])

    def test_inclusive_window_and_microsecond_after_boundary(self):
        grant = make_identity("1", "2026-09-12T10:00:00.125Z")
        out = make_control("2", "2026-09-12T10:30:00.125001Z")
        ingest(self.con, [out, grant])
        self.assertEqual(alerts(self.con), [])
        ingest(self.con, [make_control("3", "2026-09-12T10:30:00.125Z")])
        self.assertEqual(alerts(self.con)[0]["companion_id"], "3")

    def test_role_revoke_interrupts_correlation(self):
        ingest(self.con, [
            make_identity("1", "2026-09-12T10:00:00Z"),
            make_identity("2", "2026-09-12T10:10:00Z", action="revoke_role"),
            make_control("3", "2026-09-12T10:20:00Z")])
        self.assertEqual(alerts(self.con), [])

    def test_denied_revocation_does_not_remove_role_state(self):
        ingest(self.con, [
            make_identity("1", "2026-09-12T10:00:00Z"),
            make_identity("2", "2026-09-12T10:10:00Z", action="revoke_role", result="denied"),
            make_control("3", "2026-09-12T10:20:00Z")])
        self.assertEqual(alerts(self.con)[0]["companion_id"], "3")

    def test_anchor_id_stable_if_earlier_match_arrives(self):
        ingest(self.con, [make_identity("1", "2026-09-12T10:00:00Z"),
                          make_control("3", "2026-09-12T10:20:00Z")])
        first = alerts(self.con)[0]
        ingest(self.con, [make_control("2", "2026-09-12T10:10:00Z")])
        changed = alerts(self.con)[0]
        self.assertEqual(first["alert_id"], changed["alert_id"])
        self.assertEqual(changed["companion_id"], "2")

    def test_missing_source(self):
        (self.bundle / "gateway.jsonl").unlink()
        with self.assertRaisesRegex(InputError, "gateway.jsonl: expected local regular file missing"):
            load_batch(self.bundle)
        self.assertEqual(self.count(), 0)

    def test_empty_source(self):
        (self.bundle / "storage.jsonl").write_text("\n")
        with self.assertRaisesRegex(InputError, "storage.jsonl: no events"):
            load_batch(self.bundle)

    def test_malformed_json_and_schema(self):
        p = self.bundle / "control.jsonl"
        p.write_text("not JSON\n")
        with self.assertRaisesRegex(InputError, "control.jsonl:1:"):
            load_batch(self.bundle)
        p.write_text('{"event_id":"one"}\n')
        with self.assertRaisesRegex(InputError, "record fields"):
            load_batch(self.bundle)
        p.write_text('{"event_id":"one","event_id":"two"}\n')
        with self.assertRaisesRegex(InputError, "duplicate JSON key"):
            load_batch(self.bundle)

    def test_non_demo_ip_rejected(self):
        row = json.loads((self.bundle / "storage.jsonl").read_text().splitlines()[0])
        row["source_ip"] = "10.0.0.1"
        with self.assertRaisesRegex(InputError, "RFC 5737"):
            validate("storage", row)

    def test_timestamp_offsets_and_invalid_values(self):
        self.assertEqual(to_us("2026-09-12T06:00:00.125-04:00"),
                         to_us("2026-09-12T10:00:00.125Z"))
        self.assertEqual(to_us("2026-09-12T10:00:00.125001Z") -
                         to_us("2026-09-12T10:00:00.125000Z"), 1)
        for bad in ("2026-09-12T10:00:00", "2026-02-31T10:00:00Z", "bad"):
            with self.subTest(time=bad):
                with self.assertRaises(InputError):
                    to_us(bad)

    def test_dashboard_html_escaping(self):
        ingest(self.con, [make_identity("X1", "2026-09-12T10:00:00Z", subject="<script>test</script>"),
                          make_control("X2", "2026-09-12T10:01:00Z", actor="<script>test</script>")])
        report = report_html(snapshot(self.con, {"received": 2, "inserted": 2, "duplicates": 0}))
        self.assertIn("&lt;script&gt;test&lt;/script&gt;", report)
        self.assertNotIn("<script>test</script>", report)

    def test_cli_persistent_idempotency_and_report(self):
        db = str(Path(self.temp.name) / "sample.db")
        rpt = str(Path(self.temp.name) / "report.html")
        cmd = [sys.executable, str(BASE / "mini_siem.py"), "--bundle", str(self.bundle),
               "--db", db, "--report", rpt, "--json"]
        r1 = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        data1 = json.loads(r1.stdout)
        r2 = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        data2 = json.loads(r2.stdout)
        self.assertEqual(data2["batch"]["inserted"], 0)
        self.assertEqual(data2["alerts"], data1["alerts"])
        self.assertIn("Cloud signal console", Path(rpt).read_text(encoding="utf-8"))
        (self.bundle / "gateway.jsonl").unlink()
        r3 = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(r3.returncode, 2)
        self.assertEqual(r3.stdout, "")
        self.assertIn("gateway.jsonl: expected local regular file missing", r3.stderr)

if __name__ == "__main__":
    unittest.main()
