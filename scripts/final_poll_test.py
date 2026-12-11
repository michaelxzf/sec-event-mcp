"""Final test: poll the configured dataset through three different MCP paths.

  elastic -> stdio (spawned subprocess) + tool polling, small pages
  splunk  -> legacy HTTP+SSE transport + tool polling + MCP resource read
  wazuh   -> streamable-http transport + single-page polling + stats cross-check

Transports, page sizes and expected counts come from config/settings.json.
Every transport reads the same JSONL queue, so results must reconcile exactly.
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mcp.types import TextResourceContents  # noqa: E402

from sec_event_mcp.client import TRANSPORTS, call, connect, poll_all  # noqa: E402
from sec_event_mcp.config import load_settings, resolve  # noqa: E402
from sec_event_mcp.core import (FALSE_POSITIVE, TRUE_POSITIVE,  # noqa: E402
                                FP_SCENARIOS, TP_SCENARIOS)

SETTINGS = load_settings()
ACTIVE = [name for name, cfg in SETTINGS["connectors"].items() if cfg["enabled"]]
POLL_PLAN = {name: (SETTINGS["polling"]["transports"][name],
                    SETTINGS["polling"]["page_sizes"][name]) for name in ACTIVE}
EXPECTED_TOTAL = sum(SETTINGS["generation"]["plan"][name] for name in ACTIVE)
EXPECTED_FP = sum(SETTINGS["generation"]["false_positive_per_connector"][name] for name in ACTIVE)
EXPECTED_TP = EXPECTED_TOTAL - EXPECTED_FP
MARKERS = {
    "elastic": {"@timestamp", "ecs.version", "event.kind"},
    "splunk": {"sourcetype", "index", "event"},
    "wazuh": {"rule", "agent", "location"},
}
TP_NAMES = {s.name for s in TP_SCENARIOS}
FP_NAMES = {s.name for s in FP_SCENARIOS}
REPORT = resolve(SETTINGS["results_dir"]) / "final_test_report.json"


async def main() -> None:
    assert len({t for t, _ in POLL_PLAN.values()}) == len(TRANSPORTS), "use all three MCP transports"
    all_events: list[dict] = []
    summary: dict[str, object] = {}

    for connector, (transport, page_size) in POLL_PLAN.items():
        async with connect(connector, transport) as session:
            tools = {t.name for t in (await session.list_tools()).tools}
            assert "poll_events" in tools

            events = await poll_all(session, limit=page_size)
            stats = await call(session, "stats")
            assert len(events) == stats["total"], f"{connector}: poll/stats mismatch"

            for event in events:
                assert event["connector"] == connector
                assert event["ground_truth"] == event["verdict"]
                assert MARKERS[connector] <= set(event["event"]), f"{connector}: bad native document"
                if event["verdict"] == TRUE_POSITIVE:
                    assert event["scenario"] in TP_NAMES
                else:
                    assert event["scenario"] in FP_NAMES

            extra: dict[str, object] = {}
            if transport == "sse":
                resource = await session.read_resource(f"events://{connector}/recent")
                body = resource.contents[0]
                assert isinstance(body, TextResourceContents)
                extra["resource_read"] = json.loads(body.text)["count"]
            if transport == "streamable-http":
                extra["stats_cross_check"] = stats["by_verdict"]

            verdicts = {v: sum(e["verdict"] == v for e in events)
                        for v in (TRUE_POSITIVE, FALSE_POSITIVE)}
            pages = (len(events) + page_size - 1) // page_size
            summary[connector] = {"transport": transport, "page_size": page_size,
                                  "pages": pages, "events": len(events),
                                  "by_verdict": verdicts, **extra}
            print(f"[PASS] {connector:8s} via {transport:16s}: {len(events):3d} events "
                  f"in {pages} poll page(s) -> {verdicts}")
            all_events.extend(events)

    assert len(all_events) == EXPECTED_TOTAL, f"expected {EXPECTED_TOTAL} events, got {len(all_events)}"
    assert len({(e["connector"], e["id"]) for e in all_events}) == EXPECTED_TOTAL, "duplicate event ids"
    assert len({e["uid"] for e in all_events}) == EXPECTED_TOTAL, "duplicate event uids"

    fp = sum(e["verdict"] == FALSE_POSITIVE for e in all_events)
    tp = sum(e["verdict"] == TRUE_POSITIVE for e in all_events)
    assert (fp, tp) == (EXPECTED_FP, EXPECTED_TP), f"unexpected split: {fp}/{tp}"
    print(f"[PASS] reconciled {len(all_events)} events: {fp} false positive (1/3) + "
          f"{tp} genuine (2/3); {EXPECTED_TOTAL} unique ids/uids; 3 distinct transports")

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps({
        "status": "pass", "total": EXPECTED_TOTAL, "false_positive": fp, "true_positive": tp,
        "transports_used": sorted({t for t, _ in POLL_PLAN.values()}), "connectors": summary,
    }, indent=2) + "\n")
    print(f"report: {REPORT}")


if __name__ == "__main__":
    asyncio.run(main())
