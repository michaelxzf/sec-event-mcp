"""Local JSONL store and measurements for control-panel UI interactions.

Only interaction metadata is kept: view, action, target id, status, duration and
an anonymous session id. Form values, query strings and credentials are never
recorded. The CLS auto-stream reads this file through ``poll`` with a cursor.
"""
from __future__ import annotations

import fcntl
import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .config import load_settings, resolve

ACTIONS = ("load", "view", "click", "submit", "api", "error")
MAX_BATCH = 200
MAX_TEXT = 160
FIELDS = ("session_id", "view", "action", "target", "status", "detail")


def path() -> Path:
    return resolve(load_settings()["ui_telemetry"]["file"])


def _clean(value: Any, limit: int = MAX_TEXT) -> str:
    text = str(value if value is not None else "")
    text = "".join(ch for ch in text if ch.isprintable())
    return text.strip()[:limit]


def _coerce(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    action = _clean(raw.get("action"), 32)
    if action not in ACTIONS:
        return None
    status = _clean(raw.get("status"), 16) or "ok"
    if status not in ("ok", "error"):
        status = "error" if status != "ok" else "ok"
    try:
        duration = int(raw.get("duration_ms") or 0)
    except (TypeError, ValueError):
        duration = 0
    return {
        "client_ts": _clean(raw.get("client_ts"), 40),
        "session_id": _clean(raw.get("session_id"), 40),
        "view": _clean(raw.get("view"), 40) or "dashboard",
        "action": action,
        "target": _clean(raw.get("target")),
        "status": status,
        "duration_ms": max(0, min(duration, 600000)),
        "detail": _clean(raw.get("detail")),
    }


def _last_id(target: Path) -> int:
    if not target.exists():
        return 0
    with target.open("rb") as handle:
        handle.seek(0, 2)
        size = handle.tell()
        block = min(size, 8192)
        handle.seek(size - block)
        lines = handle.read().decode(errors="replace").splitlines()
    for line in reversed(lines):
        try:
            return int(json.loads(line)["id"])
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            continue
    return 0


def append(records: list[Any]) -> list[dict[str, Any]]:
    """Append a bounded batch with stable ids; returns the stored records."""
    cfg = load_settings()["ui_telemetry"]
    if not cfg["enabled"]:
        return []
    items = [item for item in (_coerce(r) for r in records[:MAX_BATCH]) if item]
    if not items:
        return []
    target = path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a+", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        last = _last_id(target)
        stored = []
        for offset, item in enumerate(items, 1):
            record = {"id": last + offset,
                      "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                      **item}
            handle.write(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")
            stored.append(record)
        handle.flush()
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    return stored


def _read_all() -> list[dict[str, Any]]:
    target = path()
    if not target.exists():
        return []
    with target.open("r", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_SH)
        lines = handle.readlines()
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    items = []
    for line in lines:
        try:
            record = json.loads(line)
            if isinstance(record, dict) and "id" in record:
                items.append(record)
        except json.JSONDecodeError:
            continue
    return items


def poll(cursor: int, limit: int = 100) -> dict[str, Any]:
    """Return records after ``cursor`` plus the count still remaining."""
    items = [r for r in _read_all() if r["id"] > cursor]
    page = items[:max(1, limit)]
    return {"records": page, "remaining": max(0, len(items) - len(page))}


def load(limit: int = 50, action: str = "", view: str = "",
         status: str = "", session_id: str = "") -> dict[str, Any]:
    items = _read_all()
    if action:
        items = [r for r in items if r.get("action") == action]
    if view:
        items = [r for r in items if r.get("view") == view]
    if status:
        items = [r for r in items if r.get("status") == status]
    if session_id:
        items = [r for r in items if r.get("session_id") == session_id]
    items.reverse()
    return {"total": len(items), "limit": limit, "items": items[:max(1, limit)],
            "path": str(path())}


def stats(minutes: int = 0) -> dict[str, Any]:
    """Measure interaction volume, latency, failures and distribution."""
    items = _read_all()
    if minutes > 0:
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)
        items = [r for r in items if _timestamp(r.get("ts")) >= cutoff]
    by_action = Counter(r.get("action") for r in items)
    by_view = Counter(r.get("view") for r in items)
    by_status = Counter(r.get("status") for r in items)
    durations = sorted(r.get("duration_ms") or 0 for r in items if r.get("action") == "api")
    api_count = len(durations)
    api_targets = Counter(r.get("target") for r in items if r.get("action") == "api")
    buckets: Counter[str] = Counter()
    for record in items:
        try:
            stamp = datetime.fromisoformat(record["ts"].replace("Z", "+00:00"))
            buckets[stamp.strftime("%Y-%m-%d %H:%M")[:15] + "0"] += 1
        except (KeyError, TypeError, ValueError):
            continue
    return {
        "total": len(items),
        "path": str(path()),
        "first_ts": items[0]["ts"] if items else None,
        "last_ts": items[-1]["ts"] if items else None,
        "sessions": len({r.get("session_id") for r in items}),
        "by_action": dict(by_action.most_common()),
        "by_view": dict(by_view.most_common()),
        "by_status": dict(by_status.most_common()),
        "api_calls": api_count,
        "avg_duration_ms": round(sum(durations) / api_count, 1) if api_count else 0,
        "p95_duration_ms": durations[min(api_count - 1, int(api_count * 0.95))] if api_count else 0,
        "max_duration_ms": durations[-1] if durations else 0,
        "top_api_targets": dict(api_targets.most_common(10)),
        "error_rate": round(by_status["error"] / len(items), 4) if items else 0,
        "timeline": [{"minute": k, "count": v} for k, v in sorted(buckets.items())[-30:]],
    }


def _timestamp(value: Any) -> datetime:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return datetime.min.replace(tzinfo=timezone.utc)


def ui_query(query: str = "event_type:ui_interaction", minutes: int = 180,
             limit: int = 50, sort: str = "desc") -> dict[str, Any]:
    """Query CLS scoped to UI interactions unless the caller already set a scope."""
    from . import cls_client
    if "event_type" not in query:
        query = ("event_type:ui_interaction" if not query or query == "*"
                 else f"event_type:ui_interaction AND ({query})")
    return cls_client.search_logs(query, minutes, limit, sort)
