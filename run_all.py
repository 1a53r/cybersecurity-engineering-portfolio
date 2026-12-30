#!/usr/bin/env python3
"""Run the nine portfolio labs and their unittest suites locally."""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
# Separate processes prevent identically named test modules from sharing state.
LABS = [
    ("cloud-native-mini-siem", ["mini_siem.py"], ["-m", "unittest", "discover", "-v"]),
    ("dmarc-analysis", ["dmarc_cli.py", "--known-source", "192.0.2.10", "samples/aggregate.xml"], ["-m", "unittest", "discover", "-s", "tests", "-v"]),
    ("saas-vendor-risk-toolkit", ["toolkit.py"], ["-m", "unittest", "discover", "-v"]),
    ("soc-mssp-dashboard", ["dashboard.py"], ["-m", "unittest", "discover", "-v"]),
    ("dfir-endpoint-investigation", ["timeline.py"], ["-m", "unittest", "discover", "-v"]),
    ("ot-ics-architecture", ["audit.py"], ["-m", "unittest", "discover", "-v"]),
    ("detection-engineering", ["detect.py"], ["-m", "unittest", "discover", "-s", "tests", "-v"]),
    ("zero-trust", ["policy.py"], ["-m", "unittest", "discover", "-v"]),
    ("ai-security", ["triage.py", "triage", "fixtures/endpoint.json"], ["-m", "unittest", "-v"]),
]


def run(args: list[str], cwd: Path) -> int:
    result = subprocess.run([sys.executable, "-B", *args], cwd=cwd, check=False)
    return result.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tests-only", action="store_true", help="Skip sample output")
    args = parser.parse_args()
    failures = []
    for name, demo, tests in LABS:
        print(f"\n--- {name} ---", flush=True)
        if not args.tests_only and run(demo, ROOT / name):
            failures.append(f"{name}: demo")
        if run(tests, ROOT / name):
            failures.append(f"{name}: tests")
    if failures:
        print("\nFAILED: " + ", ".join(failures), file=sys.stderr)
        return 1
    print("\nAll selected commands completed successfully.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
