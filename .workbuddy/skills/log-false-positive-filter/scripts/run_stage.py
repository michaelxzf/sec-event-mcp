#!/usr/bin/env python3
"""Run flow stage 5 (log-false-positive-filter) from the shared engine."""
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))
from sec_event_mcp.logflow import run_stage
if __name__ == "__main__":
    run_stage("false_positive_filter")
