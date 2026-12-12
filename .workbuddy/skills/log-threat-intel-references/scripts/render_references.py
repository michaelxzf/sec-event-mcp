#!/usr/bin/env python3
"""Regenerate the internet reference catalog's animated HTML report."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))
from sec_event_mcp import report_views

if __name__ == "__main__":
    entries = report_views.entries()
    ctx = report_views.context()
    slug = "log-threat-intel-references"
    report = report_views.analysis_views.build(slug, ctx, report_views._siblings(slug, entries))
    print(report.write())
