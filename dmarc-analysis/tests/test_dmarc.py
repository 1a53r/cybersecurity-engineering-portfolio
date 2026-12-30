import csv
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from dmarc_cli import InvalidReport, MAX_BYTES, load_reports, parse_report, summarize

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = (ROOT / "samples" / "aggregate.xml").read_bytes()


class ReportsTest(unittest.TestCase):
    def test_weighted_totals(self):
        total = summarize([parse_report(SAMPLE)])[-1]
        self.assertEqual(total["messages"], 100)
        self.assertEqual(total["dmarc_aligned_pass"], 80)
        self.assertEqual(total["dmarc_aligned_fail"], 20)
        self.assertEqual(total["dmarc_pass_percent"], "80.00")

    def test_authentication_is_not_alignment(self):
        row = summarize([parse_report(SAMPLE)])[1]
        self.assertEqual(row["dkim_auth_pass"], 15)
        self.assertEqual(row["spf_auth_pass"], 15)
        self.assertEqual(row["dkim_aligned_pass"], 0)
        self.assertEqual(row["spf_aligned_pass"], 0)
        self.assertEqual(row["dmarc_aligned_fail"], 15)

    def test_disposition_does_not_imply_pass(self):
        total = summarize([parse_report(SAMPLE)])[-1]
        self.assertEqual(total["disposition_none"], 95)
        self.assertEqual(total["disposition_reject"], 5)
        self.assertEqual(total["dmarc_aligned_pass"], 80)

    def test_either_alignment_passes(self):
        data = SAMPLE.replace(b"<dkim>pass</dkim><spf>pass</spf>",
                              b"<dkim>pass</dkim><spf>fail</spf>", 1)
        self.assertEqual(summarize([parse_report(data)])[-1]["dmarc_aligned_pass"], 80)

    def test_zero_denominator(self):
        data = SAMPLE.replace(b"<count>80</count>", b"<count>0</count>").replace(
            b"<count>15</count>", b"<count>0</count>").replace(b"<count>5</count>", b"<count>0</count>")
        total = summarize([parse_report(data)])[-1]
        self.assertEqual(total["messages"], 0)
        self.assertEqual(total["dmarc_pass_percent"], "N/A")

    def test_known_source_does_not_hide_failure(self):
        rows = summarize([parse_report(SAMPLE)], ["192.0.2.10", "198.51.100.20"])
        self.assertTrue(rows[0]["classification"].startswith("known source"))
        self.assertEqual(rows[1]["classification"], "review: alignment failures")
        self.assertIn("unclassified source", rows[2]["classification"])

    def test_duplicate_report_counted_once(self):
        with tempfile.TemporaryDirectory() as temp:
            a, b = Path(temp) / "a.xml", Path(temp) / "b.xml"
            a.write_bytes(SAMPLE)
            b.write_bytes(SAMPLE)
            reports, copies = load_reports([a, b])
            self.assertEqual((len(reports), copies), (1, 1))
            self.assertEqual(summarize(reports)[-1]["messages"], 100)

    def test_conflicting_report_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            a, b = Path(temp) / "a.xml", Path(temp) / "b.xml"
            a.write_bytes(SAMPLE)
            b.write_bytes(SAMPLE.replace(b"<count>80", b"<count>81"))
            with self.assertRaisesRegex(InvalidReport, "conflicting"):
                load_reports([a, b])

    def test_invalid_xml(self):
        with self.assertRaisesRegex(InvalidReport, "malformed"):
            parse_report(b"<feedback>")

    def test_dtd_entity(self):
        for data in (b'<!DOCTYPE feedback [<!ENTITY x SYSTEM "file:///nope">]><feedback/>',
                     b'<!DOCTYPE feedback><feedback/>',
                     b'<!ENTITY x "a"><feedback/>'):
            with self.subTest(data=data), self.assertRaisesRegex(InvalidReport, "prohibited"):
                parse_report(data)

    def test_input_cap(self):
        with self.assertRaisesRegex(InvalidReport, "byte limit"):
            parse_report(b" " * (MAX_BYTES + 1))

    def test_alternate_encoding_rejected(self):
        with self.assertRaisesRegex(InvalidReport, "UTF-8"):
            parse_report(SAMPLE.decode().encode("utf-16"))

    def test_utf16_without_bom_cannot_bypass_filter(self):
        data = '<!DOCTYPE feedback [<!ENTITY e "test">]><feedback>&e;</feedback>'.encode("utf-16-le")
        with self.assertRaisesRegex(InvalidReport, "NUL"):
            parse_report(data)

    def test_unknown_fields_ignored(self):
        data = SAMPLE.replace(b"</feedback>", b"<future_extension><domain>not checked</domain></future_extension></feedback>")
        self.assertEqual(summarize([parse_report(data)]), summarize([parse_report(SAMPLE)]))

    def test_invalid_required_fields(self):
        for old, new in (
            (b"<source_ip>192.0.2.10", b"<source_ip>999.0.0.1"),
            (b"<count>80", b"<count>-1"),
            (b"<end>1704153599", b"<end>0"),
            (b"<report_id>synthetic-001", b"<report_id>space in id"),
            (b"<header_from>example.org", b"<header_from>bad_domain"),
            (b"<p>reject", b"<p>unknown"),
            (b"<count>80</count>", b""),
            (b"<count>80</count>", b"<count>80</count><count>1</count>"),
            (b"<pct>100", b"<pct>101"),
        ):
            with self.subTest(old=old, new=new), self.assertRaises(InvalidReport):
                parse_report(SAMPLE.replace(old, new, 1))

    def test_auth_results_multiple_passing_entries_not_double_counted(self):
        data = SAMPLE.replace(b"</auth_results>", b"<dkim><domain>example.org</domain><result>pass</result></dkim></auth_results>", 1)
        self.assertEqual(summarize([parse_report(data)])[0]["dkim_auth_pass"], 80)

    def test_cli_csv_and_diagnostic(self):
        result = subprocess.run([sys.executable, str(ROOT / "dmarc_cli.py"),
                                 "--known-source", "192.0.2.10", str(ROOT / "samples" / "aggregate.xml")],
                                capture_output=True, text=True, check=True)
        self.assertEqual(list(csv.DictReader(io.StringIO(result.stdout)))[-1]["messages"], "100")
        self.assertIn("not evidence of abuse", result.stderr)

    def test_cli_invalid_no_partial_output(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "broken.xml"
            path.write_bytes(b"<feedback")
            result = subprocess.run([sys.executable, str(ROOT / "dmarc_cli.py"),
                                     str(ROOT / "samples" / "aggregate.xml"), str(path)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertIn("ERROR:", result.stderr)


if __name__ == "__main__":
    unittest.main()
