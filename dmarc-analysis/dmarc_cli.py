"""Offline analyzer for a conservative RFC 7489 aggregate-report subset."""
import argparse
import collections
import csv
import hashlib
import ipaddress
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

MAX_BYTES = 2_000_000
MAX_COUNT = 2**63 - 1
MAX_EPOCH = 253402300799
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
REPORT_ID = re.compile(r"[A-Za-z0-9._:@/+\-]{1,256}")
EMAIL_LOCAL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}")


class InvalidReport(ValueError):
    pass


def node(parent, name, optional=False):
    nodes = parent.findall(name)
    if len(nodes) > 1 or (not nodes and not optional):
        raise InvalidReport(f"expected exactly one {name} in {parent.tag}")
    return nodes[0] if nodes else None


def value(parent, name, optional=False):
    child = node(parent, name, optional)
    if child is None:
        return None
    if len(child) or child.text is None or not child.text.strip():
        raise InvalidReport(f"invalid {name}")
    return child.text.strip()


def choice(parent, name, valid, optional=False):
    item = value(parent, name, optional)
    if item is not None and item not in valid:
        raise InvalidReport(f"invalid {name}: expected one of {', '.join(valid)}")
    return item


def integer(parent, name, maximum=MAX_COUNT):
    item = value(parent, name)
    if not re.fullmatch(r"[0-9]{1,19}", item):
        raise InvalidReport(f"invalid integer {name}")
    number = int(item)
    if number > maximum:
        raise InvalidReport(f"{name} exceeds supported maximum")
    return number


def domain(item):
    # ASCII DNS names, including punycode; no wildcard or trailing dot.
    item = item.lower()
    if len(item) > 253 or not all(LABEL.fullmatch(label) for label in item.split(".")):
        raise InvalidReport("invalid domain identifier")
    return item


def email(item):
    if item.count("@") != 1:
        raise InvalidReport("invalid reporter email")
    local, host = item.split("@")
    if not EMAIL_LOCAL.fullmatch(local) or local.startswith(".") or local.endswith(".") or ".." in local:
        raise InvalidReport("unsupported reporter email")
    return local + "@" + domain(host)


@dataclass(frozen=True)
class Record:
    ip: str
    count: int
    dkim_aligned: bool
    spf_aligned: bool
    dkim_auth_pass: bool
    spf_auth_pass: bool
    disposition: str
    header_from: str


@dataclass(frozen=True)
class Report:
    reporter: str
    report_id: str
    policy_domain: str
    begin: int
    end: int
    digest: str
    records: tuple

    @property
    def key(self):
        return self.reporter, self.policy_domain, self.report_id


def parse_report(data):
    if len(data) > MAX_BYTES:
        raise InvalidReport("input exceeds byte limit")
    try:
        xml = data.decode("utf-8-sig")
    except UnicodeError as exc:
        raise InvalidReport("only UTF-8 XML is supported") from exc
    # NUL can make Expat reinterpret a string as UTF-16/32, bypassing the
    # declaration filter; XML 1.0 forbids NUL in ordinary UTF-8 documents.
    if "\x00" in xml:
        raise InvalidReport("only UTF-8 XML without NUL is supported")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", xml, re.IGNORECASE):
        raise InvalidReport("DTD and entity declarations prohibited")
    # Parse decoded text: prevents reinterpretation as an alternate encoding.
    try:
        root = ET.fromstring(xml)
    except (ET.ParseError, ValueError) as exc:
        raise InvalidReport("malformed XML") from exc
    if root.tag != "feedback":
        raise InvalidReport("expected unnamespaced feedback root")
    choice(root, "version", ("1.0",), optional=True)
    meta = node(root, "report_metadata")
    org = value(meta, "org_name")
    if len(org) > 256 or not org.isprintable():
        raise InvalidReport("invalid organization name")
    reporter = email(value(meta, "email"))
    ident = value(meta, "report_id")
    if not REPORT_ID.fullmatch(ident):
        raise InvalidReport("unsupported report identifier")
    date_range = node(meta, "date_range")
    begin = integer(date_range, "begin", MAX_EPOCH)
    end = integer(date_range, "end", MAX_EPOCH)
    if end < begin:
        raise InvalidReport("report date_range ends before it begins")
    policy = node(root, "policy_published")
    policy_domain = domain(value(policy, "domain"))
    choice(policy, "p", ("none", "quarantine", "reject"))
    choice(policy, "sp", ("none", "quarantine", "reject"), optional=True)
    for name in ("adkim", "aspf"):
        choice(policy, name, ("r", "s"), optional=True)
    if node(policy, "pct", optional=True) is not None:
        integer(policy, "pct", 100)
    records = []
    for record in root.findall("record"):
        row = node(record, "row")
        try:
            ip = str(ipaddress.ip_address(value(row, "source_ip")))
        except ValueError as exc:
            raise InvalidReport("invalid source_ip") from exc
        if "%" in ip:
            raise InvalidReport("scoped IP is unsupported")
        count = integer(row, "count")
        evaluation = node(row, "policy_evaluated")
        disposition = choice(evaluation, "disposition", ("none", "quarantine", "reject"))
        dkim_aligned = choice(evaluation, "dkim", ("pass", "fail")) == "pass"
        spf_aligned = choice(evaluation, "spf", ("pass", "fail")) == "pass"
        ids = node(record, "identifiers")
        header_from = domain(value(ids, "header_from"))
        for reason in evaluation.findall("reason"):
            choice(reason, "type", ("forwarded", "sampled_out", "trusted_forwarder",
                                     "mailing_list", "local_policy", "other"))
        auth = node(record, "auth_results")
        passing = {"dkim": False, "spf": False}
        for mechanism, options in (
            ("dkim", ("none", "pass", "fail", "policy", "neutral", "temperror", "permerror")),
            ("spf", ("none", "neutral", "pass", "fail", "softfail", "temperror", "permerror")),
        ):
            for result in auth.findall(mechanism):
                domain(value(result, "domain"))
                if mechanism == "spf":
                    choice(result, "scope", ("helo", "mfrom"), optional=True)
                else:
                    selector = value(result, "selector", optional=True)
                    if selector is not None:
                        domain(selector)
                if choice(result, "result", options) == "pass":
                    passing[mechanism] = True
        records.append(Record(ip, count, dkim_aligned, spf_aligned,
                              passing["dkim"], passing["spf"], disposition, header_from))
    if not records:
        raise InvalidReport("at least one record is required")
    return Report(reporter, ident, policy_domain, begin, end,
                  hashlib.sha256(data).hexdigest(), tuple(records))


def load_reports(paths):
    reports = {}
    duplicates = 0
    for path in paths:
        try:
            with Path(path).open("rb") as handle:
                report = parse_report(handle.read(MAX_BYTES + 1))
        except (OSError, InvalidReport) as exc:
            raise InvalidReport(f"{path}: {exc}") from exc
        if report.key in reports:
            if report.digest != reports[report.key].digest:
                raise InvalidReport(f"conflicting reports with the same reporter/domain/ID: {report.key!r}")
            duplicates += 1
        else:
            reports[report.key] = report
    return list(reports.values()), duplicates


FIELDS = ("source_ip", "classification", "messages", "dkim_auth_pass", "spf_auth_pass",
          "dkim_aligned_pass", "spf_aligned_pass", "dmarc_aligned_pass",
          "dmarc_aligned_fail", "dmarc_pass_percent", "disposition_none",
          "disposition_quarantine", "disposition_reject")
COUNTS = tuple(k for k in FIELDS if k not in ("source_ip", "classification", "dmarc_pass_percent"))


def percent(n, total):
    return f"{n * 100 / total:.2f}" if total else "N/A"


def summarize(reports, known_sources=()):
    known = {str(ipaddress.ip_address(ip)) for ip in known_sources}
    groups = collections.defaultdict(collections.Counter)
    for report in reports:
        for record in report.records:
            c = groups[record.ip]
            n = record.count
            c["messages"] += n
            c["dkim_auth_pass"] += n * record.dkim_auth_pass
            c["spf_auth_pass"] += n * record.spf_auth_pass
            c["dkim_aligned_pass"] += n * record.dkim_aligned
            c["spf_aligned_pass"] += n * record.spf_aligned
            passed = record.dkim_aligned or record.spf_aligned
            c["dmarc_aligned_pass"] += n * passed
            c["dmarc_aligned_fail"] += n * (not passed)
            c["disposition_" + record.disposition] += n
    rows = []
    for ip, counts in sorted(groups.items(), key=lambda entry: (ipaddress.ip_address(entry[0]).version,
                                                                int(ipaddress.ip_address(entry[0])))):
        flags = []
        if ip not in known:
            flags.append("unclassified source")
        if counts["dmarc_aligned_fail"]:
            flags.append("alignment failures")
        classification = "review: " + "; ".join(flags) if flags else "known source; no reported alignment failures"
        rows.append({"source_ip": ip, "classification": classification,
                     **{k: counts[k] for k in COUNTS},
                     "dmarc_pass_percent": percent(counts["dmarc_aligned_pass"], counts["messages"])})
    totals = {k: sum(row[k] for row in rows) for k in COUNTS}
    rows.append({"source_ip": "TOTAL", "classification": "aggregate",
                 **totals, "dmarc_pass_percent": percent(totals["dmarc_aligned_pass"], totals["messages"])})
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", nargs="+", help="UTF-8 XML aggregate report paths")
    parser.add_argument("--known-source", action="append", default=[], metavar="IP",
                        help="locally supplied exact source IP; repeat as needed")
    args = parser.parse_args(argv)
    try:
        for ip in args.known_source:
            if "%" in ip:
                raise ValueError("scoped known-source IP is unsupported")
        reports, duplicates = load_reports(args.reports)
        rows = summarize(reports, args.known_source)
    except (InvalidReport, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    writer = csv.DictWriter(sys.stdout, FIELDS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    print(f"Accepted {len(reports)} unique report(s); skipped {duplicates} exact duplicate(s). "
          "Review labels are not evidence of abuse.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
