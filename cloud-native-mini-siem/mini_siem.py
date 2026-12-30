#!/usr/bin/env python3
"""Local synthetic cloud log analytics prototype; never calls cloud services."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import html
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
from typing import Any

BASE = Path(__file__).resolve().parent
SQL = BASE / "sql"
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

SCHEMAS = {
    "identity": ("event_id", "time", "tenant", "operator", "subject", "action", "role", "result"),
    "control": ("event_id", "time", "tenant", "actor", "operation", "resource", "value", "result"),
    "storage": ("event_id", "time", "tenant", "accessor", "verb", "container", "source_ip", "outcome"),
    "gateway": ("event_id", "time", "tenant", "principal", "service", "source_address", "decision"),
}
DETECTIONS = ("detect_role_use.sql", "detect_public_read.sql", "detect_audit_gap.sql")


class InputError(ValueError):
    """Validation or replay conflict; do not accept an incomplete batch."""


@dataclass(frozen=True)
class Validated:
    source: str
    event_id: str
    time_us: int
    time_original: str
    payload: str
    fingerprint: str


def sql(filename: str) -> str:
    return (SQL / filename).read_text(encoding="utf-8")


def to_us(text: str) -> int:
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})", text):
        raise InputError("time must be explicit ISO 8601 with seconds and UTC offset")
    try:
        ts = datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise InputError("invalid date/time") from exc
    delta = ts - EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def from_us(value: int) -> str:
    return (EPOCH + timedelta(microseconds=value)).isoformat(timespec="auto").replace("+00:00", "Z")


def enum(value: str, accepted: set[str], label: str) -> None:
    if value not in accepted:
        raise InputError(f"unsupported {label}: {value!r}")


def demo_ip(text: str) -> None:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError as exc:
        raise InputError("invalid IP address") from exc
    if not any(ip in ipaddress.ip_network(net) for net in
               ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")):
        raise InputError("source IP must be an RFC 5737 documentation address")


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    row: dict[str, Any] = {}
    for k, val in pairs:
        if k in row:
            raise InputError(f"duplicate JSON key {k!r}")
        row[k] = val
    return row


def validate(source: str, row: Any) -> Validated:
    if not isinstance(row, dict) or set(row) != set(SCHEMAS[source]):
        raise InputError("record fields do not match the source schema")
    if any(not isinstance(v, str) or not v or len(v) > 200 or
           any(ord(ch) < 32 or ord(ch) == 127 for ch in v) for v in row.values()):
        raise InputError("fields must be non-empty printable strings of at most 200 characters")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", row["event_id"]):
        raise InputError("invalid event ID")
    if not re.fullmatch(r"demo-tenant-[a-z0-9_-]+", row["tenant"]):
        raise InputError("tenant must identify a fictional demo")
    time_us = to_us(row["time"])
    if source == "identity":
        enum(row["action"], {"grant_role", "revoke_role"}, "action")
        enum(row["role"], {"admin", "viewer"}, "role")
        enum(row["result"], {"success", "denied"}, "result")
    elif source == "control":
        choices = {"admin_operation": {"config_update"}, "storage_access": {"public", "private"},
                   "audit_state": {"enabled", "disabled"}}
        enum(row["operation"], set(choices), "operation")
        enum(row["value"], choices[row["operation"]], "value")
        enum(row["result"], {"success", "denied"}, "result")
    elif source == "storage":
        enum(row["verb"], {"read", "write"}, "verb")
        enum(row["outcome"], {"success", "denied"}, "outcome")
        demo_ip(row["source_ip"])
    else:
        enum(row["decision"], {"allow", "deny"}, "decision")
        demo_ip(row["source_address"])
    # Conservatively treat a changed original timestamp/field as a replay conflict.
    payload = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return Validated(source, row["event_id"], time_us, row["time"], payload,
                     sha256(payload.encode("utf-8")).hexdigest())


def load_batch(bundle: Path) -> list[Validated]:
    records: list[Validated] = []
    for source in SCHEMAS:
        path = bundle / (source + ".jsonl")
        if path.is_symlink() or not path.is_file():
            raise InputError(f"{path.name}: expected local regular file missing")
        before = len(records)
        try:
            with path.open(encoding="utf-8") as f:
                for n, line in enumerate(f, 1):
                    if not line.strip():
                        continue
                    try:
                        records.append(validate(source, json.loads(line, object_pairs_hook=unique_object)))
                    except (ValueError, TypeError) as exc:
                        raise InputError(f"{path.name}:{n}: {exc}") from exc
        except (OSError, UnicodeError) as exc:
            raise InputError(f"{path.name}: unreadable or invalid encoding") from exc
        if len(records) == before:
            raise InputError(f"{path.name}: no events; source coverage unconfirmed")
    return records


def connect(db: str = ":memory:") -> sqlite3.Connection:
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    try:
        con.execute("SELECT json_extract('{\"ready\":1}','$.ready')").fetchone()
        con.executescript(sql("schema.sql"))
    except Exception:
        con.close()
        raise
    return con


def ingest(con: sqlite3.Connection, batch: list[Validated]) -> dict[str, int]:
    """Apply one validated batch atomically. Duplicate ID/content is a no-op."""
    inserted = duplicates = 0
    with con:
        con.execute("BEGIN IMMEDIATE")
        for item in batch:
            old = con.execute("SELECT fingerprint,payload FROM raw_events WHERE source=? AND event_id=?",
                              (item.source, item.event_id)).fetchone()
            if old:
                if old["fingerprint"] != item.fingerprint or old["payload"] != item.payload:
                    raise InputError(f"conflicting replay: {item.source}/{item.event_id}")
                duplicates += 1
                continue
            con.execute("INSERT INTO raw_events VALUES (?,?,?,?,?,?)",
                        (item.source, item.event_id, item.time_us, item.time_original,
                         item.payload, item.fingerprint))
            inserted += 1
        con.execute(sql("normalize.sql"))
        counts = con.execute("SELECT (SELECT count(*) FROM raw_events), (SELECT count(*) FROM events)").fetchone()
        if counts[0] != counts[1]:
            raise InputError("raw and normalized row counts disagree")
    return {"received": len(batch), "inserted": inserted, "duplicates": duplicates}


def alerts(con: sqlite3.Connection) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for filename in DETECTIONS:
        for row in con.execute(sql(filename)):
            alert = dict(row)
            alert["anchor_utc"] = from_us(alert.pop("anchor_time"))
            alert["companion_utc"] = from_us(alert.pop("companion_time"))
            # JSON tuple encoding avoids ambiguity if IDs include separators.
            key = [alert["rule_id"], alert["tenant"], alert["anchor_source"], alert["anchor_id"]]
            alert["alert_id"] = "AL-" + sha256(json.dumps(key, separators=(",", ":")).encode()).hexdigest()[:20]
            found.append(alert)
    return sorted(found, key=lambda a: (to_us(a["anchor_utc"]), a["rule_id"], a["alert_id"]))


def snapshot(con: sqlite3.Connection, batch_stats: dict[str, int]) -> dict[str, Any]:
    by_source = {r["source"]: r["n"] for r in con.execute(
        "SELECT source,count(*) n FROM events GROUP BY source ORDER BY source")}
    details: list[dict[str, Any]] = []
    for row in con.execute("SELECT * FROM events ORDER BY time_us,source,event_id"):
        event = dict(row)
        event["time_utc"] = from_us(event.pop("time_us"))
        details.append(event)
    return {"batch": batch_stats, "events_by_source": by_source,
            "event_count": len(details), "alerts": alerts(con), "events": details}


def report_html(result: dict[str, Any]) -> str:
    esc = lambda value: html.escape(str(value), quote=True)
    alerts_ = result["alerts"]
    totals = result["events_by_source"]
    high = sum(a["severity"] == "high" for a in alerts_)
    cards = [
        ("Normalized events", result["event_count"]),
        ("Detection anchors", len(alerts_)),
        ("High review priority", high),
        ("Replay duplicates", result["batch"]["duplicates"]),
    ]
    cards_html = "".join(f'<section class="card"><span>{esc(k)}</span><strong>{esc(v)}</strong></section>'
                         for k, v in cards)
    max_count = max(totals.values(), default=1)
    bars = "".join(f'<div class="barline"><span>{esc(k)}</span><div class="track"><div class="bar" '
                   f'style="width:{100 * v / max_count:.1f}%"></div></div><b>{v}</b></div>'
                   for k, v in totals.items())
    rows = "".join("<tr>" + "".join(f"<td>{esc(v)}</td>" for v in (
        a["rule_id"], a["severity"], a["tenant"], a["entity"], a["description"],
        a["anchor_utc"], f'{a["anchor_source"]}/{a["anchor_id"]}',
        a["companion_utc"], f'{a["companion_source"]}/{a["companion_id"]}')) + "</tr>" for a in alerts_)
    event_rows = "".join("<tr>" + "".join(f"<td>{esc(v)}</td>" for v in (
        e["time_utc"], e["source"], e["event_id"], e["tenant"], e["event_type"], e["actor"],
        e["target"], e["state"] or "—", e["outcome"], e["client_ip"] or "—")) + "</tr>" for e in result["events"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Cloud signal console | Synthetic lab</title>
<style>
:root {{color-scheme:dark;--bg:#08121e;--card:#132439;--line:#2c4561;--accent:#51d8c5}}
*{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:#edf5ff;font:15px/1.5 system-ui,sans-serif}}
main{{max-width:1440px;margin:auto;padding:28px}} h1{{font-size:clamp(26px,4vw,42px);margin:6px 0}}
h2{{margin:24px 0 12px;font-size:19px;color:#add8ee}} .tag{{color:var(--accent);font-weight:750;letter-spacing:.08em}}
.note{{color:#b5c8dc}} .cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(185px,1fr));gap:12px}}
.card,.panel{{border:1px solid var(--line);border-radius:12px;background:var(--card);padding:16px}}
.card span{{display:block;color:#b6c7d9}} .card strong{{display:block;font-size:31px;color:var(--accent)}}
.barline{{display:grid;grid-template-columns:90px 1fr 36px;gap:14px;align-items:center;margin:10px 0}}
.track{{background:#233b54;height:12px;border-radius:4px;overflow:hidden}} .bar{{background:var(--accent);height:12px}}
.scroll{{overflow-x:auto}} table{{border-collapse:collapse;width:100%;min-width:960px;text-align:left}}
th,td{{padding:11px 8px;border-bottom:1px solid var(--line);vertical-align:top}} th{{color:#add8ee;font-size:13px}}
</style></head><body><main><div class="tag">OFFLINE • SYNTHETIC • STATUS: REVIEW ONLY</div>
<h1>Cloud signal console</h1><p class="note">AI-assisted fictional data. This is a static, local analytics snapshot; alerts are review leads, not proof of compromise.</p>
<div class="cards">{cards_html}</div><h2>Normalized events by source</h2><div class="panel">{bars}</div>
<h2>SQL detections</h2><section class="panel scroll"><table><thead><tr>
<th>Rule</th><th>Priority</th><th>Tenant</th><th>Entity</th><th>Observation</th><th>Anchor UTC</th><th>Anchor evidence</th><th>Match UTC</th><th>Match evidence</th>
</tr></thead><tbody>{rows}</tbody></table></section>
<h2>Evidence event index</h2><section class="panel scroll"><table><thead><tr>
<th>Event UTC</th><th>Source</th><th>ID</th><th>Tenant</th><th>Type</th><th>Actor</th><th>Target</th><th>State</th><th>Outcome</th><th>Client IP</th>
</tr></thead><tbody>{event_rows}</tbody></table></section>
<p class="note">Local SQLite SQL correlations, no cloud deployment or external services. Source completeness is checked for the supplied fixture, not a live environment.</p>
</main></body></html>"""


def save_report(path: Path, content: str) -> None:
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False,
                                     prefix="siem-report-", suffix=".tmp", dir=path.parent) as out:
        temp = Path(out.name)
        out.write(content)
    try:
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, default=BASE / "data")
    parser.add_argument("--db", default=":memory:", help="local SQLite path; default ephemeral")
    parser.add_argument("--report", type=Path, help="optional local static HTML destination")
    parser.add_argument("--json", action="store_true", help="machine-readable snapshot")
    args = parser.parse_args(argv)
    try:
        if args.report and args.db != ":memory:" and args.report.resolve() == Path(args.db).resolve():
            raise InputError("report destination must not be the database")
        batch = load_batch(args.bundle)
        con = connect(args.db)
        try:
            stats = ingest(con, batch)
            result = snapshot(con, stats)
        finally:
            con.close()
        if args.report:
            save_report(args.report, report_html(result))
    except (InputError, OSError, sqlite3.Error) as exc:
        print(f"Pipeline stopped: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Synthetic mini SIEM | events={result['event_count']} | alerts={len(result['alerts'])}")
        print(f"Batch received={stats['received']} inserted={stats['inserted']} duplicates={stats['duplicates']}")
        for alert in result["alerts"]:
            print(f"{alert['rule_id']} {alert['severity'].upper()} {alert['tenant']} {alert['entity']}")
            print(f"  {alert['anchor_source']}/{alert['anchor_id']} @ {alert['anchor_utc']} -> "
                  f"{alert['companion_source']}/{alert['companion_id']} @ {alert['companion_utc']}")
        if args.report:
            print(f"Static report saved: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
