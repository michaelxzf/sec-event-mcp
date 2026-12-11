"""Generate exactly 100 events via MCP: 33 false positive (1/3), 67 genuine (2/3).

The three connectors share the workload 34/33/33 with 11 false positives each.
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sec_event_mcp.client import call, connect  # noqa: E402

PLAN = {"elastic": (34, 11), "splunk": (33, 11), "wazuh": (33, 11)}
TOTAL = 100
FALSE_POSITIVES = 33
REPORT = Path(__file__).resolve().parent.parent / "results" / "generation_report.json"


async def main() -> None:
    assert sum(c for c, _ in PLAN.values()) == TOTAL
    assert sum(fp for _, fp in PLAN.values()) == FALSE_POSITIVES
    report: dict[str, object] = {}
    for connector, (count, fp) in PLAN.items():
        async with connect(connector, "streamable-http") as session:
            await call(session, "reset")
            result = await call(session, "generate_batch",
                                {"count": count, "false_positive_count": fp, "seed": 20261211})
            stats = await call(session, "stats")
            assert result["generated"] == count and stats["total"] == count
            assert stats["by_verdict"] == {"false_positive": fp, "true_positive": count - fp}
            report[connector] = {"count": count, "false_positive": fp,
                                 "true_positive": count - fp, "stats": stats}
            print(f"[OK] {connector}: {count} events = {fp} false positive + {count - fp} genuine")

    total_fp = sum(v["false_positive"] for v in report.values())  # type: ignore[union-attr]
    total_tp = sum(v["true_positive"] for v in report.values())  # type: ignore[union-attr]
    assert total_fp == FALSE_POSITIVES and total_tp == 67 and total_fp + total_tp == TOTAL
    print(f"[OK] dataset: {TOTAL} events = {total_fp} false positive (1/3) + "
          f"{total_tp} genuine (2/3)")

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps({"total": TOTAL, "false_positive": total_fp,
                                  "true_positive": total_tp, "plan": report}, indent=2) + "\n")
    print(f"report: {REPORT}")


if __name__ == "__main__":
    asyncio.run(main())
