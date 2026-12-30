from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from detect import BASE, Event, Settings, detect, load_events

T0 = datetime(2026, 10, 14, tzinfo=timezone.utc)


def auth(eid, minute, user="user", ip="192.0.2.1", outcome="failure"):
    return Event(eid, T0 + timedelta(minutes=minute), "auth", user=user,
                 source_ip=ip, outcome=outcome)


class DetectionTests(unittest.TestCase):
    def test_fixture_and_evidence(self):
        alerts = detect(load_events(BASE / "data" / "synthetic_events.jsonl"),
                        Settings.load(BASE / "rules" / "thresholds.json"))
        self.assertEqual([a.rule_id for a in alerts], ["DET-001", "DET-002", "DET-003"])
        self.assertEqual(alerts[0].evidence, tuple(f"A{i:02}" for i in range(1, 7)))
        self.assertEqual(alerts[1].evidence, tuple(f"B{i:02}" for i in range(1, 6)))
        self.assertEqual(alerts[2].evidence, ("D02",))

    def test_failure_threshold_and_inclusive_boundary(self):
        events = [auth(f"f{i}", i) for i in range(5)]
        self.assertEqual(len(detect(events + [auth("s", 10, outcome="success")], Settings())), 1)
        self.assertEqual(detect(events + [auth("s", 11, outcome="success")], Settings()), [])

    def test_success_resets_failure_sequence(self):
        events = [auth(f"f{i}", i) for i in range(4)]
        events += [auth("s1", 4, outcome="success"), auth("f4", 5),
                   auth("s2", 6, outcome="success")]
        self.assertEqual(detect(events, Settings()), [])

    def test_auth_identity_and_source_are_separate(self):
        failures = [auth(f"f{i}", i) for i in range(5)]
        success = [auth("s1", 5, user="another", outcome="success"),
                   auth("s2", 6, ip="192.0.2.2", outcome="success")]
        self.assertEqual(detect(failures + success, Settings()), [])

    def test_spray_requires_distinct_accounts(self):
        events = [auth(f"f{i}", i) for i in range(6)]
        self.assertEqual(detect(events, Settings()), [])

    def test_spray_suppression_and_rearm(self):
        events = [auth(f"f{i}", i, user=f"u{i}") for i in range(6)]
        events += [auth(f"later{i}", 20 + i, user=f"u{i}") for i in range(5)]
        alerts = detect(events, Settings())
        self.assertEqual([a.rule_id for a in alerts], ["DET-002", "DET-002"])
        self.assertEqual(alerts[0].evidence[-1], "f4")
        self.assertEqual(alerts[1].evidence[-1], "later4")

    def test_spray_not_correlated_across_ips(self):
        events = [auth(f"f{i}", i, user=f"u{i}", ip=f"192.0.2.{i+1}") for i in range(6)]
        self.assertEqual(detect(events, Settings()), [])

    def test_endpoint_blocked_does_not_alert(self):
        events = [Event("e1", T0, "endpoint", device="demo", action="tamper_blocked"),
                  Event("e2", T0, "endpoint", device="demo", action="healthy")]
        self.assertEqual(detect(events, Settings()), [])
        alerts = detect(events + [Event("e3", T0, "endpoint", device="demo",
                                       action="sensor_disabled")], Settings())
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "DET-003")

    def test_offset_and_case_normalization(self):
        row = dict(event_id="e1", timestamp="2026-10-14T01:00:00+01:00",
                   kind="auth", user="Case.User", source_ip="192.0.2.1", outcome="success")
        e = Event.parse(row)
        self.assertEqual(e.timestamp, T0)
        self.assertEqual(e.user, "case.user")

    def test_invalid_and_duplicate_input(self):
        row = dict(event_id="e1", timestamp="2026-10-14T00:00:00Z",
                   kind="auth", user="demo", source_ip="192.0.2.1", outcome="success")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            path.write_text(json.dumps(row) + "\n" + json.dumps(row), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "events.jsonl:2: duplicate event_id"):
                load_events(path)
            row["timestamp"] = "2026-10-14T00:00:00"
            path.write_text(json.dumps(row), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "timestamp must include an offset"):
                load_events(path)

    def test_config_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "invalid.json"
            path.write_text('{"failure_count": 0}', encoding="utf-8")
            with self.assertRaises(ValueError):
                Settings.load(path)


if __name__ == "__main__":
    unittest.main()
