"""Ingest observed detonation telemetry from an external isolated sandbox.

This module never launches a process, fetches a sample or opens a network
connection. It only reads JSON telemetry that a real sandbox already produced,
checks the isolation attestation and exposes each observed process together
with its purpose for the sandbox report.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TELEMETRY_DIR = ROOT / "results" / "real_sandbox"

ISOLATION_FIELDS = (
    "isolated_network",
    "disposable_snapshot",
    "controlled_egress",
    "no_production_credentials",
)
SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _process(row: dict) -> dict:
    return {
        "name": str(row.get("name") or "unknown process"),
        "pid": row.get("pid"),
        "parent": row.get("parent") or "unknown",
        "purpose": str(row.get("purpose") or "unspecified; the sandbox telemetry should state a purpose"),
        "technique": row.get("technique") or "unmapped",
        "command_line": row.get("command_line") or "not recorded",
        "observed": True,
    }


def load_observed(directory: Path | None = None) -> dict:
    """Return validated observed runs, or an empty result with reasons."""
    d = directory or TELEMETRY_DIR
    result = {"enabled": False, "directory": str(d), "runs": [], "process_count": 0, "rejected": []}
    if not d.is_dir():
        result["rejected"].append("no telemetry directory; drop sandbox JSON files into results/real_sandbox/")
        return result
    for path in sorted(d.glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            result["rejected"].append(f"{path.name}: unreadable JSON ({type(exc).__name__})")
            continue
        if not isinstance(doc, dict):
            result["rejected"].append(f"{path.name}: expected a JSON object")
            continue
        iso = doc.get("isolation") or {}
        missing = [f for f in ISOLATION_FIELDS if not iso.get(f)]
        digest = str(doc.get("sample_sha256") or "")
        if missing:
            result["rejected"].append(f"{path.name}: missing isolation attestation: {', '.join(missing)}")
            continue
        if not SHA256.match(digest):
            result["rejected"].append(f"{path.name}: sample_sha256 must be a real 64-hex artifact hash")
            continue
        procs = doc.get("processes")
        if not isinstance(procs, list) or not procs:
            result["rejected"].append(f"{path.name}: no observed process telemetry")
            continue
        result["runs"].append({
            "file": path.name,
            "sandbox": str(doc.get("sandbox") or "unspecified isolated sandbox"),
            "sample_sha256": digest,
            "observed_at": str(doc.get("observed_at") or "unspecified"),
            "verdict": str(doc.get("verdict") or "unspecified"),
            "isolation": {f: bool(iso.get(f)) for f in ISOLATION_FIELDS},
            "processes": [_process(p) for p in procs if isinstance(p, dict)],
            "network": doc.get("network") or [],
            "filesystem": doc.get("filesystem") or [],
        })
    result["process_count"] = sum(len(r["processes"]) for r in result["runs"])
    result["enabled"] = bool(result["runs"])
    return result
