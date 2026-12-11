"""Live MCP poll flow demo.

Traces the real protocol conversation while polling the generated dataset:

    initialize -> tools/list -> tools/call poll_events (cursor loop)
              -> resources/read (SSE) -> tools/call stats -> reconcile

Each connector uses its configured transport: elastic/stdio, splunk/sse,
wazuh/streamable-http. Read-only: no events are generated or removed.
"""
from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timezone
from typing import Any

from mcp.types import TextResourceContents

from .client import call, connect
from .config import load_settings, resolve
from .core import FALSE_POSITIVE, TRUE_POSITIVE

PHASE_ORDER = ["initialize", "tools/list", "poll_events", "resources/read", "stats", "reconcile"]


async def run_demo() -> dict[str, Any]:
    settings = load_settings()
    active = [n for n, c in settings["connectors"].items() if c["enabled"]]
    steps: list[dict[str, Any]] = []
    all_events: list[dict[str, Any]] = []
    connector_summary: dict[str, Any] = {}
    started = time.perf_counter()

    def record(phase: str, method: str, connector: str, transport: str,
               request: dict[str, Any], response: dict[str, Any],
               duration_ms: float, note: str = "") -> None:
        steps.append({
            "index": len(steps) + 1, "phase": phase, "method": method,
            "connector": connector, "transport": transport,
            "request": request, "response": response,
            "duration_ms": round(duration_ms, 1), "note": note,
        })

    for connector in active:
        transport = settings["polling"]["transports"][connector]
        page_size = settings["polling"]["page_sizes"][connector]
        init_capture: list[Any] = []
        t0 = time.perf_counter()
        async with connect(connector, transport, capture=init_capture) as session:
            init = init_capture[0]
            record("initialize", "initialize", connector, transport,
                   {"client": "poll_demo", "transport": transport},
                   {"protocolVersion": init.protocolVersion,
                    "serverInfo": {"name": init.serverInfo.name,
                                   "version": init.serverInfo.version},
                    "capabilities": [k for k, v in init.capabilities.model_dump().items() if v]},
                   (time.perf_counter() - t0) * 1000,
                   "MCP session established; handshake exposes server capabilities")

            t0 = time.perf_counter()
            tools = [t.name for t in (await session.list_tools()).tools]
            record("tools/list", "tools/list", connector, transport, {},
                   {"tools": tools, "count": len(tools)},
                   (time.perf_counter() - t0) * 1000,
                   "Discover the polling tool surface before calling it")

            cursor, chain, pages = 0, [], 0
            while True:
                request = {"since_id": cursor, "limit": page_size}
                t0 = time.perf_counter()
                page = await call(session, "poll_events", request)
                duration = (time.perf_counter() - t0) * 1000
                events = page["events"]
                sample = ({k: events[0][k] for k in ("id", "uid", "verdict", "scenario")}
                          if events else None)
                record("poll_events", "tools/call:poll_events", connector, transport, request,
                       {"count": page["count"], "next_since_id": page["next_since_id"],
                        "remaining": page["remaining"], "first_event": sample},
                       duration,
                       f"Cursor page {pages + 1}: {page['count']} events, "
                       f"{page['remaining']} left in queue")
                chain.append({"since_id": request["since_id"], "limit": request["limit"],
                              "count": page["count"], "next_since_id": page["next_since_id"],
                              "remaining": page["remaining"]})
                all_events.extend(events)
                pages += 1
                if not events or page["remaining"] == 0:
                    break
                cursor = page["next_since_id"]

            resource_count = None
            if transport == "sse":
                t0 = time.perf_counter()
                resource = await session.read_resource(f"events://{connector}/recent")
                body = resource.contents[0]
                resource_count = json.loads(body.text)["count"] if isinstance(body, TextResourceContents) else None
                record("resources/read", "resources/read", connector, transport,
                       {"uri": f"events://{connector}/recent"},
                       {"count": resource_count},
                       (time.perf_counter() - t0) * 1000,
                       "Same queue read through an MCP resource instead of a tool")

            t0 = time.perf_counter()
            stats = await call(session, "stats")
            record("stats", "tools/call:stats", connector, transport, {},
                   {"total": stats["total"], "by_verdict": stats["by_verdict"]},
                   (time.perf_counter() - t0) * 1000,
                   "Cross-check the polled page count against server-side stats")

            connector_summary[connector] = {
                "transport": transport, "page_size": page_size, "pages": pages,
                "events": sum(c["count"] for c in chain), "cursor_chain": chain,
                "resource_read": resource_count, "stats": stats,
                "consistent": sum(c["count"] for c in chain) == stats["total"],
            }

    fp = sum(e["verdict"] == FALSE_POSITIVE for e in all_events)
    tp = sum(e["verdict"] == TRUE_POSITIVE for e in all_events)
    expected_total = sum(settings["generation"]["plan"][n] for n in active)
    expected_fp = sum(settings["generation"]["false_positive_per_connector"][n] for n in active)
    expected_tp = expected_total - expected_fp
    unique = len({(e["connector"], e["id"]) for e in all_events}) == len(all_events)
    unique_uid = len({e["uid"] for e in all_events}) == len(all_events)
    consistent = all(c["consistent"] for c in connector_summary.values())
    ok = (fp, tp, len(all_events)) == (expected_fp, expected_tp, expected_total) and unique and unique_uid and consistent

    response = {
        "status": "pass" if ok else "fail", "total": len(all_events),
        "false_positive": fp, "true_positive": tp,
        "expected": {"total": expected_total, "false_positive": expected_fp,
                     "true_positive": expected_tp},
        "unique_ids": unique, "unique_uids": unique_uid,
        "connectors_consistent": consistent,
        "transports_used": sorted({settings["polling"]["transports"][n] for n in active}),
    }
    record("reconcile", "reconcile", "all", "all",
           {"connectors": active}, response, 0,
           "Cursor pages from all transports reconciled into one ground-truth dataset")

    return {
        "status": response["status"], "steps": steps, "connectors": connector_summary,
        "totals": response, "phases": PHASE_ORDER,
        "duration_ms": round((time.perf_counter() - started) * 1000, 1),
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def format_flow(report: dict[str, Any]) -> str:
    lines = ["=== MCP POLL FLOW DEMO ===",
             "MCP client -> initialize -> tools/list -> poll_events(cursor loop) "
             "-> resources/read -> stats -> reconcile", ""]
    for step in report["steps"]:
        target = f"{step['connector']}/{step['transport']}"
        req = json.dumps(step["request"], separators=(",", ":")) if step["request"] else ""
        if step["phase"] == "poll_events":
            r = step["response"]
            detail = f"count={r['count']} next_since_id={r['next_since_id']} remaining={r['remaining']}"
        elif step["phase"] == "initialize":
            detail = f"protocol={step['response']['protocolVersion']} server={step['response']['serverInfo']['name']}"
        elif step["phase"] == "tools/list":
            detail = f"{step['response']['count']} tools"
        elif step["phase"] == "resources/read":
            detail = f"count={step['response']['count']}"
        elif step["phase"] == "stats":
            detail = f"total={step['response']['total']} {step['response']['by_verdict']}"
        else:
            detail = f"status={step['response']['status']} total={step['response']['total']}"
        lines.append(f"[{step['index']:02d}] {target:30s} {step['method']:24s} {req:42s} -> {detail}")
    t = report["totals"]
    lines += ["", f"RESULT {t['status'].upper()}: {t['total']} events "
             f"({t['false_positive']} false positive + {t['true_positive']} genuine) "
             f"via {', '.join(t['transports_used'])} in {report['duration_ms']} ms"]
    return "\n".join(lines)


def main() -> None:
    report = asyncio.run(run_demo())
    print(format_flow(report))
    path = resolve(load_settings()["results_dir"]) / "poll_demo_report.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"report: {path}")
    if report["status"] != "pass":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
