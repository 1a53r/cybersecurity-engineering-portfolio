#!/usr/bin/env python3
"""Offline detection-as-code example; reads local synthetic JSONL only."""
from __future__ import annotations

import argparse
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import sys
from typing import Iterable

BASE = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Event:
    event_id: str
    timestamp: datetime
    kind: str
    user: str = ""
    source_ip: str = ""
    device: str = ""
    outcome: str = ""
    action: str = ""

    @classmethod
    def parse(cls, row: dict) -> Event:
        if not isinstance(row, dict):
            raise ValueError("event must be a JSON object")

        def required(key: str) -> str:
            val = row.get(key)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{key} must be a non-empty string")
            return val

        event_id = required("event_id")
        ts = datetime.fromisoformat(required("timestamp").replace("Z", "+00:00"))
        if ts.tzinfo is None:
            raise ValueError("timestamp must include an offset")
        ts = ts.astimezone(timezone.utc)
        kind = required("kind")
        if kind == "auth":
            outcome = required("outcome")
            if outcome not in {"failure", "success"}:
                raise ValueError("unsupported auth outcome")
            return cls(event_id, ts, kind, user=required("user").casefold(),
                       source_ip=str(ipaddress.ip_address(required("source_ip"))),
                       outcome=outcome)
        if kind == "endpoint":
            action = required("action")
            if action not in {"sensor_disabled", "tamper_blocked", "healthy"}:
                raise ValueError("unsupported endpoint action")
            return cls(event_id, ts, kind, device=required("device").casefold(),
                       action=action)
        raise ValueError(f"unsupported event kind {kind!r}")


def load_events(path: Path) -> list[Event]:
    events: list[Event] = []
    ids: set[str] = set()
    with path.open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                event = Event.parse(json.loads(line))
                if event.event_id in ids:
                    raise ValueError(f"duplicate event_id {event.event_id!r}")
                ids.add(event.event_id)
                events.append(event)
            except (ValueError, TypeError) as exc:
                raise ValueError(f"{path.name}:{lineno}: {exc}") from exc
    return events


@dataclass(frozen=True)
class Settings:
    failure_count: int = 5
    failure_window_minutes: int = 10
    spray_accounts: int = 5
    spray_window_minutes: int = 5

    @classmethod
    def load(cls, path: Path) -> Settings:
        with path.open(encoding="utf-8") as f:
            val = json.load(f)
        if not isinstance(val, dict) or set(val) != set(cls.__dataclass_fields__):
            raise ValueError("settings must have exactly the documented four integer fields")
        if any(type(n) is not int or n < 1 for n in val.values()):
            raise ValueError("all settings must be positive integers")
        return cls(**val)


@dataclass(frozen=True)
class Alert:
    rule_id: str
    severity: str
    timestamp: str
    entity: str
    evidence: tuple[str, ...]
    confidence_note: str


def to_iso(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def detect(events: Iterable[Event], settings: Settings) -> list[Alert]:
    """Sorted event-time evaluation; exact inclusive windows; no external actions."""
    failed_by_identity: dict[tuple[str, str], deque[Event]] = defaultdict(deque)
    failed_by_source: dict[str, deque[Event]] = defaultdict(deque)
    spray_active: set[str] = set()
    alerts: list[Alert] = []

    def emit(rule: str, severity: str, event: Event, entity: str,
             evidence: Iterable[Event], note: str) -> None:
        alerts.append(Alert(rule, severity, to_iso(event.timestamp), entity,
                            tuple(e.event_id for e in evidence), note))

    def prune(queue: deque[Event], cutoff: datetime) -> None:
        while queue and queue[0].timestamp < cutoff:
            queue.popleft()

    # Event ID tie-break is deterministic, not intended to infer a causal ordering.
    ordered = sorted(events, key=lambda event: (event.timestamp, event.event_id))
    if len({e.event_id for e in ordered}) != len(ordered):
        raise ValueError("duplicate event IDs are not accepted")
    for e in ordered:
        if e.kind == "auth":
            identity = (e.user, e.source_ip)
            failures = failed_by_identity[identity]
            prune(failures, e.timestamp - timedelta(minutes=settings.failure_window_minutes))
            if e.outcome == "failure":
                failures.append(e)
                source_queue = failed_by_source[e.source_ip]
                prune(source_queue, e.timestamp - timedelta(minutes=settings.spray_window_minutes))
                pre_accounts = {old.user for old in source_queue}
                if len(pre_accounts) < settings.spray_accounts:
                    spray_active.discard(e.source_ip)
                source_queue.append(e)
                accounts = {old.user for old in source_queue}
                if (len(accounts) >= settings.spray_accounts
                        and e.source_ip not in spray_active):
                    emit("DET-002", "medium", e, e.source_ip, source_queue,
                         f"{len(accounts)} distinct accounts with failures; verify shared egress.")
                    spray_active.add(e.source_ip)
            else:
                if len(failures) >= settings.failure_count:
                    emit("DET-001", "high", e, f"{e.user} @ {e.source_ip}",
                         [*failures, e],
                         f"{len(failures)} failures preceded a success in the evaluation window.")
                # A normal success terminates that identity/source's failure sequence.
                failures.clear()
        elif e.kind == "endpoint" and e.action == "sensor_disabled":
            emit("DET-003", "high", e, e.device, [e],
                 "Sensor-disabled signal; validate maintenance and coverage.")
    return alerts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=Path, default=BASE / "data" / "synthetic_events.jsonl")
    parser.add_argument("--settings", type=Path, default=BASE / "rules" / "thresholds.json")
    parser.add_argument("--json", action="store_true", help="emit machine-readable alert JSON")
    args = parser.parse_args(argv)
    try:
        events = load_events(args.events)
        results = detect(events, Settings.load(args.settings))
    except (ValueError, OSError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps([alert.__dict__ for alert in results], indent=2))
    else:
        print(f"Evaluated {len(events)} synthetic events | {len(results)} alerts")
        for alert in results:
            print(f"{alert.timestamp}  {alert.rule_id}  {alert.severity.upper():6}  {alert.entity}")
            print(f"  Evidence: {', '.join(alert.evidence)}")
            print(f"  {alert.confidence_note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
