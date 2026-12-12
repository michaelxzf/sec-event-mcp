"""Lookup helpers for the verified internet reference catalog.

config/threat_references.json is a static, versioned snapshot of authoritative
public sources (MITRE ATT&CK, NIST, CISA, MITRE ATLAS, OWASP). Report rendering
never performs network access: it only cites entries from this local catalog.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CATALOG_PATH = ROOT / "config" / "threat_references.json"
CATALOG = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
BY_ID = {s["id"]: s for s in CATALOG["sources"]}


def compact(ids: list[str], relevance: str = "", limit: int | None = None) -> list[dict]:
    """Resolve ids to citation dicts, deduplicated and in catalog order."""
    out, seen = [], set()
    for rid in ids:
        if rid in seen or rid not in BY_ID:
            continue
        seen.add(rid)
        s = BY_ID[rid]
        out.append({"id": s["id"], "source": s["source"], "title": s["title"], "url": s["url"],
                    "category": s["category"], "tactic": s["tactic"], "technique": s["technique"],
                    "summary": s["summary"], "verified_by": s["verified_by"],
                    "retrieved_at": CATALOG["retrieved_at"], "relevance": relevance})
    return out[:limit] if limit else out


def _lookup(key: str, value: str, relevance: str = "", limit: int | None = None) -> list[dict]:
    return compact(CATALOG.get(key, {}).get(value, []), relevance, limit)


def for_technique(technique: str, relevance: str = "") -> list[dict]:
    return _lookup("technique_map", technique, relevance or f"ATT&CK reference for {technique}")


def for_scenario(scenario: str, relevance: str = "") -> list[dict]:
    return _lookup("scenario_map", scenario, relevance or f"Reference context for scenario {scenario}")


def for_artifact(artifact: str, relevance: str = "") -> list[dict]:
    return _lookup("artifact_map", artifact, relevance or f"Sandbox/malware guidance for {artifact}")


def for_risk(kind: str, relevance: str = "") -> list[dict]:
    return _lookup("risk_map", kind, relevance or f"Risk-analysis reference for {kind}", limit=6)


def for_stage(stage: str) -> list[dict]:
    return _lookup("stage_map", stage, f"External reference for flow stage {stage}", limit=6)


def for_expert(skill: str) -> list[dict]:
    return _lookup("expert_map", skill, f"External reference for {skill}", limit=5)


def all_sources() -> list[dict]:
    return compact(list(BY_ID), "Catalog entry · verified internet reference")


def merge(*groups: list[dict], limit: int | None = None) -> list[dict]:
    seen, out = set(), []
    for group in groups:
        for ref in group:
            if ref["id"] not in seen:
                seen.add(ref["id"])
                out.append(ref)
    return out[:limit] if limit else out


def stats() -> dict:
    return {"version": CATALOG["version"], "retrieved_at": CATALOG["retrieved_at"],
            "source_count": CATALOG["source_count"], "techniques": len(CATALOG["technique_map"]),
            "scenarios": len(CATALOG["scenario_map"]), "artifacts": len(CATALOG["artifact_map"]),
            "risk_categories": len(CATALOG["risk_map"]), "catalog": str(CATALOG_PATH.relative_to(ROOT))}
