from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from timeline import BASE, EvidenceError, parse_records, read_verified, timestamp, utc_string


class TimelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bundle = Path(self.tmp.name) / "evidence"
        shutil.copytree(BASE / "evidence", self.bundle)

    def replace_and_rehash(self, file, text):
        """For parser tests only: simulate an integrity-correct malformed export."""
        path = self.bundle / file
        path.write_text(text, encoding="utf-8")
        data = path.read_bytes()
        manifest_path = self.bundle / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["artifacts"][file] = {"size_bytes": len(data), "sha256": sha256(data).hexdigest()}
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    def test_manifest_and_order(self):
        rows = parse_records(read_verified(self.bundle))
        self.assertEqual(len(rows), 11)
        self.assertEqual([r.event_id for r in rows],
                         ["E-001", "E-005", "I-001", "I-002", "N-001", "E-002",
                          "E-003", "N-002", "N-003", "E-004", "I-003"])
        self.assertEqual(rows[5].record_number, 4)
        self.assertEqual(rows[5].timestamp_original, "2026-10-14T09:20:00-04:00")
        self.assertEqual(utc_string(rows[5].timestamp_utc), "2026-10-14T13:20:00Z")

    def test_same_length_tamper(self):
        p = self.bundle / "network.csv"
        b = p.read_bytes()
        p.write_bytes(b.replace(b",allow,", b",deny_,", 1))
        self.assertEqual(len(p.read_bytes()), len(b))
        with self.assertRaisesRegex(EvidenceError, "network.csv: evidence integrity mismatch"):
            read_verified(self.bundle)

    def test_size_change(self):
        p = self.bundle / "endpoint.jsonl"
        p.write_bytes(p.read_bytes() + b"\n")
        with self.assertRaisesRegex(EvidenceError, "endpoint.jsonl: evidence integrity mismatch"):
            read_verified(self.bundle)

    def test_missing_artifact(self):
        (self.bundle / "identity.jsonl").unlink()
        with self.assertRaisesRegex(EvidenceError, "identity.jsonl: expected regular evidence file"):
            read_verified(self.bundle)

    def test_manifest_traversal_is_rejected(self):
        m = self.bundle / "manifest.json"
        data = json.loads(m.read_text())
        data["artifacts"]["../outside"] = data["artifacts"].pop("identity.jsonl")
        m.write_text(json.dumps(data))
        with self.assertRaisesRegex(EvidenceError, "artifact set"):
            read_verified(self.bundle)

    def test_malformed_manifest(self):
        (self.bundle / "manifest.json").write_text("{", encoding="utf-8")
        with self.assertRaisesRegex(EvidenceError, "manifest unreadable or invalid"):
            read_verified(self.bundle)

    def test_malformed_json_line(self):
        self.replace_and_rehash("endpoint.jsonl", "{not json}\n")
        with self.assertRaisesRegex(EvidenceError, "endpoint.jsonl:1: invalid JSON"):
            parse_records(read_verified(self.bundle))

    def test_missing_field(self):
        row = json.loads((self.bundle / "endpoint.jsonl").read_text().splitlines()[0])
        del row["endpoint"]
        self.replace_and_rehash("endpoint.jsonl", json.dumps(row) + "\n")
        with self.assertRaisesRegex(EvidenceError, "endpoint.jsonl:1: missing or invalid endpoint"):
            parse_records(read_verified(self.bundle))

    def test_duplicate_event_ids(self):
        p = self.bundle / "endpoint.jsonl"
        text = p.read_text()
        self.replace_and_rehash("endpoint.jsonl", text + text.splitlines()[0] + "\n")
        with self.assertRaisesRegex(EvidenceError, "duplicate event ID E-004"):
            parse_records(read_verified(self.bundle))

    def test_empty_source(self):
        self.replace_and_rehash("identity.jsonl", "\n")
        with self.assertRaisesRegex(EvidenceError, "identity.jsonl: no records"):
            parse_records(read_verified(self.bundle))

    def test_csv_missing_column_value(self):
        self.replace_and_rehash("network.csv",
            "event_id,timestamp,endpoint,destination_ip,action,protocol\n"
            "N-001,2026-10-14T13:19:00Z,demo-ws-014,192.0.2.10,allow\n")
        with self.assertRaisesRegex(EvidenceError, "network.csv:2: missing or excess CSV columns"):
            parse_records(read_verified(self.bundle))

    def test_timezone_offsets_and_precision(self):
        expected = datetime(2026, 10, 14, 13, 0, tzinfo=timezone.utc)
        self.assertEqual(timestamp("2026-10-14T09:00:00-04:00"), expected)
        self.assertEqual(timestamp("2026-10-14T14:00:00+01:00"), expected)
        self.assertEqual(timestamp("2026-10-14T13:00:00.125Z").microsecond, 125000)

    def test_malformed_or_naive_timestamp(self):
        for bad in ["2026-10-14T09:00:00", "2026-02-31T09:00:00Z", "not a time"]:
            with self.subTest(bad=bad):
                with self.assertRaises(EvidenceError):
                    timestamp(bad)

    def test_cli_json_and_fail_closed(self):
        result = subprocess.run([sys.executable, str(BASE / "timeline.py"), "--bundle",
                                 str(self.bundle), "--json"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(json.loads(result.stdout)["observations"]), 11)
        (self.bundle / "identity.jsonl").unlink()
        bad = subprocess.run([sys.executable, str(BASE / "timeline.py"), "--bundle",
                              str(self.bundle), "--json"], capture_output=True, text=True)
        self.assertEqual(bad.returncode, 2)
        self.assertEqual(bad.stdout, "")
        self.assertIn("STOP:", bad.stderr)


if __name__ == "__main__":
    unittest.main()
