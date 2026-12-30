"""Deterministic metrics and rendering contract tests."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from datetime import timedelta
from pathlib import Path
from dashboard import (DataError, evaluate_milestone, nearest_rank, parse_time, report,
                       render, render_svg, sla_summary, validate)
from generate_fixture import make

ROOT=Path(__file__).resolve().parent


class MetricsTests(unittest.TestCase):
    def setUp(self):
        self.raw=make()

    def test_fixture_and_expected_totals(self):
        self.assertEqual(json.loads((ROOT/"data/synthetic_soc.json").read_text()),self.raw)
        r=report(self.raw); o=r["overall"]
        self.assertEqual(o["count"],24)
        self.assertEqual((o["ack"]["met"],o["ack"]["breached"],o["ack"]["pending"],o["ack"]["unknown"]),(17,4,2,1))
        self.assertAlmostEqual(o["ack"]["rate"],17/21)
        self.assertEqual((o["contain"]["met"],o["contain"]["breached"],o["contain"]["pending"],o["contain"]["unknown"]),(13,7,3,1))
        self.assertAlmostEqual(o["contain"]["rate"],13/20)
        self.assertEqual((r["validated"],r["coverage_pairs"]),(7,12))
        self.assertEqual(len(o["backlog"]),9)

    def test_sla_exact_completed_boundary(self):
        opened=parse_time("2026-04-15T11:00:00Z","opened")
        case={"opened_at":opened,"ack_at":opened+timedelta(minutes=15),"status":"acknowledged"}
        self.assertEqual(evaluate_milestone(case,"ack_at",15,opened+timedelta(hours=1)),("met",15))
        case["ack_at"]+=timedelta(seconds=1)
        self.assertEqual(evaluate_milestone(case,"ack_at",15,opened+timedelta(hours=1))[0],"breached")

    def test_open_unmatured_at_boundary_and_overdue(self):
        opened=parse_time("2026-04-15T11:00:00Z","opened")
        case={"opened_at":opened,"ack_at":None,"status":"new"}
        self.assertEqual(evaluate_milestone(case,"ack_at",15,opened+timedelta(minutes=15)),("pending",None))
        self.assertEqual(evaluate_milestone(case,"ack_at",15,opened+timedelta(minutes=16)),("breached",None))

    def test_missing_expected_milestone_is_unknown_not_pass_or_failure(self):
        r=report(self.raw)
        a=r["overall"]["ack"]; c=r["overall"]["contain"]
        self.assertEqual((a["unknown"],c["unknown"]),(1,1))
        self.assertEqual((a["eligible"],c["eligible"]),(21,20))
        exceptions={x["id"]:x["issues"] for x in r["overall"]["exceptions"]}
        self.assertIn("Ack unknown",exceptions["LAB-010"])
        self.assertIn("Containment unknown",exceptions["LAB-011"])

    def test_latency_sample_excludes_incomplete_and_missing_timestamps(self):
        r=report(self.raw)["overall"]
        self.assertEqual(r["detection"],{"sample":23,"unknown":1,"p50":33,"p90":90})
        self.assertEqual(r["ack"]["sample"],20)
        self.assertEqual(r["contain"]["sample"],16)
        self.assertEqual(r["contain"]["p50"],242.5)

    def test_contained_but_not_closed_stays_in_backlog(self):
        backlog=report(self.raw)["overall"]["backlog"]
        ids={x["id"] for x in backlog}
        self.assertIn("LAB-019",ids);self.assertIn("LAB-022",ids)
        self.assertNotIn("LAB-001",ids)
        self.assertEqual(backlog[0]["id"],"LAB-018")

    def test_ties_have_stable_order_and_all_weakest_providers(self):
        a=copy.deepcopy(self.raw["incidents"][0])
        b={**a,"case_id":"LAB-999","provider":"B"}
        self.raw["incidents"]=[b,a]
        r=report(self.raw)
        self.assertEqual([p["id"] for p in r["provider_metrics"]],["A","B"])
        self.assertEqual(r["weakest_containment"],["Provider A","Provider B"])
        for case in self.raw["incidents"]:
            case["status"]="new";case["ack_at"]=case["contain_at"]=case["closed_at"]=None
        r=report(self.raw)
        self.assertEqual([x["id"] for x in r["overall"]["backlog"]],["LAB-001","LAB-999"])

    def test_zero_denominator_shown_as_unknown(self):
        s=sla_summary([("pending",None),("unknown",None)])
        self.assertIsNone(s["rate"]);self.assertEqual(s["eligible"],0)
        self.assertIsNone(s["p50"]);self.assertIsNone(s["p90"])
        self.raw["incidents"]=[]
        r=report(self.raw)
        self.assertIsNone(r["overall"]["ack"]["rate"])
        self.assertEqual(r["weakest_containment"],[])

    def test_p90_nearest_rank(self):
        self.assertEqual(nearest_rank([1,10,2,9,4,3,5,8,6,7],0.9),9)
        self.assertEqual(nearest_rank([1],0.9),1)
        self.assertIsNone(nearest_rank([],0.9))

    def test_invalid_input_rejected(self):
        mutations=[
            lambda a: a["incidents"].append(copy.deepcopy(a["incidents"][0])),
            lambda a: a["coverage"].pop(),
            lambda a: a["targets"]["P1"].update(ack_min=True),
            lambda a: a["incidents"][0].update(ack_at="2027-01-01T00:00:00Z"),
            lambda a: a["incidents"][0].update(status="new"),
            lambda a: a["incidents"][0].update(opened_at="2026-4-8T15:00:00Z"),
            lambda a: a["incidents"][0].update(provider="unknown"),
        ]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                changed=copy.deepcopy(self.raw);mutate(changed)
                with self.assertRaises(DataError):validate(changed)

    def test_render_escapes_untrusted_fields_and_matches_derived_metrics(self):
        self.raw["providers"][0]["name"]="<script>alert(1)</script>"
        r=report(self.raw);page=render(r);svg=render_svg(r)
        self.assertNotIn("<script>",page)
        self.assertIn("&lt;script&gt;",page)
        self.assertIn("81.0%",page);self.assertIn("65.0%",svg)
        self.assertIn("24",svg);self.assertIn("SYNTHETIC / NOT LIVE",page)
        self.assertNotIn("<script",svg);ET.fromstring(svg)
        self.assertEqual(render(r),render(report(self.raw)))

    def test_cli_creates_both_outputs_and_fails_closed_for_invalid_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp);page=base/"dash.html";svg=base/"dash.svg";bad=base/"bad.json"
            cli=[sys.executable,str(ROOT/"dashboard.py")]
            outcome=subprocess.run([*cli,"--output",str(page),"--snapshot",str(svg)],
                                   capture_output=True,text=True,check=True)
            self.assertIn("24 synthetic cases",outcome.stdout)
            self.assertTrue(page.exists());self.assertTrue(svg.exists())
            before=page.read_bytes()
            bad.write_text('{"schema_version":1,"schema_version":2}',encoding="utf-8")
            rejected=subprocess.run([*cli,"--input",str(bad),"--output",str(page)],
                                    capture_output=True,text=True)
            self.assertEqual(rejected.returncode,1)
            self.assertIn("not generated",rejected.stderr)
            self.assertEqual(page.read_bytes(),before)


if __name__=="__main__":unittest.main()
