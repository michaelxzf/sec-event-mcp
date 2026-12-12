#!/usr/bin/env python3
"""Regenerate the cls-ui-telemetry skill's animated HTML report."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))
from sec_event_mcp import report_views

if __name__ == "__main__":
    entries = report_views.entries()
    report = report_views.build_expert("cls-ui-telemetry", report_views.context(),
                                      report_views._siblings("cls-ui-telemetry", entries))
    print(report.write())
