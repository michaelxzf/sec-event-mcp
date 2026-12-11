"""Generate the configured dataset via MCP (default: 100 events, 33 FP / 67 genuine)."""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sec_event_mcp.client import call, connect  # noqa: E402
from sec_event_mcp.config import load_settings, resolve  # noqa: E402

SETTINGS = load_settings()
GEN = SETTINGS["generation"]
ACTIVE = [name for name, cfg in SETTINGS["connectors"].items() if cfg["enabled"]]
PLAN = {name: (GEN["plan"][name], GEN["false_positive_per_connector"][name]) for name in ACTIVE}
TOTAL = sum(count for count, _ in PLAN.values())
FALSE_POSITIVES = sum(fp for _, fp in PLAN.values())
TRUE_POSITIVES = TOTAL - FALSE_POSITIVES
SEED = SETTINGS["seed"]
REPORT = resolve(SETTINGS["results_dir"]) / "generation_report.json"


async def main() -> None:
    assert PLAN, "no enabled connectors"
    report: dict[str, object] = {}
    for connector, (count, fp) in PLAN.items():
        async with connect(connector, "streamable-http") as session:
            await call(session, "reset")
            result = await call(session, "generate_batch",
                                {"count": count, "false_positive_count": fp, "seed": SEED})
            stats = await call(session, "stats")
            assert result["generated"] == count and stats["total"] == count
            assert stats["by_verdict"] == {"false_positive": fp, "true_positive": count - fp}
            report[connector] = {"count": count, "false_positive": fp,
                                 "true_positive": count - fp, "stats": stats}
            print(f"[OK] {connector}: {count} events = {fp} false positive + {count - fp} genuine")

    total_fp = sum(v["false_positive"] for v in report.values())  # type: ignore[union-attr]
    total_tp = sum(v["true_positive"] for v in report.values())  # type: ignore[union-attr]
    assert (total_fp, total_tp, total_fp + total_tp) == (FALSE_POSITIVES, TRUE_POSITIVES, TOTAL)
    print(f"[OK] dataset: {TOTAL} events = {total_fp} false positive (1/3) + "
          f"{total_tp} genuine (2/3)")

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps({"total": TOTAL, "false_positive": total_fp,
                                  "true_positive": total_tp, "plan": report}, indent=2) + "\n")
    print(f"report: {REPORT}")


if __name__ == "__main__":
    asyncio.run(main())
