#!/usr/bin/env python3
"""Verify a fictional evidence bundle and build an offline, normalized timeline."""
from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import ipaddress
import io
import json
from pathlib import Path
import re
import sys
from typing import Any

BASE = Path(__file__).resolve().parent
EXPECTED = {
    "endpoint.jsonl": "endpoint",
    "identity.jsonl": "identity",
    "network.csv": "network",
}
EVENT_PATTERN = re.compile(r"^[EIN]-[0-9]{3}$")


class EvidenceError(ValueError):
    """Evidence is missing, changed or malformed; stop rather than infer."""


@dataclass(frozen=True)
class Record:
    event_id: str
    timestamp_utc: datetime
    timestamp_original: str
    source: str
    file: str
    record_number: int
    endpoint: str
    observation: str


def read_verified(bundle: Path) -> dict[str, bytes]:
    """Verify expected artifacts, then parse those exact bytes (no reread)."""
    try:
        manifest = json.loads((bundle / "manifest.json").read_bytes())
    except (OSError, ValueError) as exc:
        raise EvidenceError(f"manifest unreadable or invalid: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("case_id") != "DEMO-DFIR-001":
        raise EvidenceError("manifest must identify DEMO-DFIR-001")
    entries = manifest.get("artifacts")
    if not isinstance(entries, dict) or set(entries) != set(EXPECTED):
        raise EvidenceError("manifest artifact set does not match the case specification")
    verified: dict[str, bytes] = {}
    for filename in sorted(EXPECTED):
        info = entries[filename]
        if (not isinstance(info, dict) or set(info) != {"sha256", "size_bytes"}
                or not isinstance(info["sha256"], str)
                or re.fullmatch("[0-9a-f]{64}", info["sha256"]) is None
                or type(info["size_bytes"]) is not int or info["size_bytes"] < 0):
            raise EvidenceError(f"{filename}: invalid manifest metadata")
        path = bundle / filename
        if path.is_symlink() or not path.is_file():
            raise EvidenceError(f"{filename}: expected regular evidence file is missing or a symlink")
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise EvidenceError(f"{filename}: unreadable") from exc
        if len(data) != info["size_bytes"] or sha256(data).hexdigest() != info["sha256"]:
            raise EvidenceError(f"{filename}: evidence integrity mismatch")
        verified[filename] = data
    return verified


def timestamp(text: str) -> datetime:
    # Strict ISO 8601 date/time with seconds and explicit Z or numeric offset.
    if not isinstance(text, str) or re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})", text
    ) is None:
        raise EvidenceError("timestamp must be explicit ISO 8601 with seconds and UTC offset")
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise EvidenceError("timestamp is not a valid date/time") from exc


def text_field(row: dict[str, Any], key: str) -> str:
    val = row.get(key)
    if not isinstance(val, str) or not val.strip():
        raise EvidenceError(f"missing or invalid {key}")
    # Keep evidence one line in terminal and ensure no embedded control chars.
    if any(ord(char) < 32 or ord(char) == 127 for char in val):
        raise EvidenceError(f"control character in {key}")
    return val


def normalize(row: dict[str, Any], source: str, filename: str, n: int) -> Record:
    if not isinstance(row, dict):
        raise EvidenceError("record must be an object")
    event_id = text_field(row, "event_id")
    if not EVENT_PATTERN.fullmatch(event_id) or event_id[0] != source[0].upper():
        raise EvidenceError("event_id does not match source format")
    original = text_field(row, "timestamp")
    ts = timestamp(original)
    device = text_field(row, "endpoint")
    if not re.fullmatch(r"demo-ws-[0-9]{3}", device):
        raise EvidenceError("endpoint must be a fictional demo workstation identifier")

    if source == "endpoint":
        typ = text_field(row, "event_type")
        detail = text_field(row, "detail")
        if typ not in {"process_start", "sensor_health", "file_scan", "sensor_alert"}:
            raise EvidenceError("unknown endpoint event_type")
        observation = f"{typ}: {detail}"
    elif source == "identity":
        account = text_field(row, "account")
        outcome = text_field(row, "outcome")
        mfa = text_field(row, "mfa")
        if outcome not in {"success", "failure"} or mfa not in {"passed", "not_requested", "unknown"}:
            raise EvidenceError("unknown identity outcome or MFA status")
        observation = f"authentication {outcome}; account={account}; MFA={mfa}"
    elif source == "network":
        dest = text_field(row, "destination_ip")
        try:
            ip = ipaddress.ip_address(dest)
        except ValueError as exc:
            raise EvidenceError("invalid destination_ip") from exc
        # RFC 5737 documentation-only ranges keep the demonstration fictional.
        if not any(ip in ipaddress.ip_network(net) for net in
                   ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")):
            raise EvidenceError("destination_ip is outside the synthetic documentation ranges")
        action = text_field(row, "action")
        if action not in {"allow", "deny"}:
            raise EvidenceError("unknown network action")
        protocol = text_field(row, "protocol")
        if protocol not in {"https", "dns"}:
            raise EvidenceError("unknown network protocol")
        observation = f"flow {action}; destination={ip}; protocol={protocol}; payload unavailable"
    else:
        raise EvidenceError("unknown record source")
    return Record(event_id, ts, original, source, filename, n, device, observation)


def parse_records(verified: dict[str, bytes]) -> list[Record]:
    records: list[Record] = []
    seen: set[str] = set()
    for filename, source in EXPECTED.items():
        try:
            text = verified[filename].decode("utf-8")
        except (UnicodeError, KeyError) as exc:
            raise EvidenceError(f"{filename}: invalid or missing verified bytes") from exc
        before_count = len(records)
        def append_row(row: dict[str, Any], n: int) -> None:
            try:
                if source == "network" and (None in row or any(val is None for val in row.values())):
                    raise EvidenceError("missing or excess CSV columns")
                r = normalize(row, source, filename, n)
                if r.event_id in seen:
                    raise EvidenceError(f"duplicate event ID {r.event_id}")
                seen.add(r.event_id)
                records.append(r)
            except (ValueError, TypeError) as exc:
                raise EvidenceError(f"{filename}:{n}: {exc}") from exc

        if filename.endswith(".jsonl"):
            for n, line in enumerate(text.splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except ValueError as exc:
                    raise EvidenceError(f"{filename}:{n}: invalid JSON") from exc
                append_row(row, n)
        else:
            reader = csv.DictReader(io.StringIO(text), strict=True)
            try:
                if reader.fieldnames != ["event_id", "timestamp", "endpoint", "destination_ip", "action", "protocol"]:
                    raise EvidenceError(f"{filename}: unexpected CSV columns")
                # Physical CSV line number; fixture contains no multiline records.
                for row in reader:
                    append_row(row, reader.line_num)
            except csv.Error as exc:
                raise EvidenceError(f"{filename}:{reader.line_num}: malformed CSV") from exc
        if len(records) == before_count:
            raise EvidenceError(f"{filename}: no records")
    return sorted(records, key=lambda r: (r.timestamp_utc, r.source, r.event_id))


def utc_string(ts: datetime) -> str:
    return ts.isoformat(timespec="auto").replace("+00:00", "Z")


def as_json(record: Record) -> dict[str, Any]:
    return {
        "timestamp_utc": utc_string(record.timestamp_utc),
        "timestamp_original": record.timestamp_original,
        "event_id": record.event_id,
        "source": record.source,
        "file": record.file,
        "record_number": record.record_number,
        "endpoint": record.endpoint,
        "observation": record.observation,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, default=BASE / "evidence")
    parser.add_argument("--json", action="store_true", help="emit normalized observations as JSON")
    args = parser.parse_args(argv)
    try:
        verified = read_verified(args.bundle)
        records = parse_records(verified)
    except EvidenceError as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"case_id": "DEMO-DFIR-001", "verified_artifacts": sorted(verified),
                          "observations": [as_json(r) for r in records]}, indent=2))
    else:
        print(f"DEMO-DFIR-001 | integrity verified: {len(verified)} artifacts | {len(records)} observations")
        for r in records:
            print(f"{utc_string(r.timestamp_utc)} | {r.event_id} | {r.endpoint} | {r.observation}")
            print(f"  Provenance: {r.file}:{r.record_number}; original time {r.timestamp_original}")
        print("No automated attribution, compromise determination, or response action performed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
