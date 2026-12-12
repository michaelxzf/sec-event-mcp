#!/usr/bin/env python3
"""Regenerate the log-ai-security-analysis analysis view and its HTML report."""
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))
from sec_event_mcp import report_views
if __name__ == "__main__":
    entries = report_views.entries()
    ctx = report_views.context()
    r = report_views.analysis_views.build("log-ai-security-analysis", ctx, report_views._siblings("log-ai-security-analysis", entries))
    print(r.write())
