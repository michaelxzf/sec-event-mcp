"""Smoke-test the three MCP connectors over streamable-http.

Checks tool discovery, health, schema differences, single-event generation,
cursor-based polling, resources and stats for every connector.
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mcp.types import TextResourceContents  # noqa: E402

from sec_event_mcp.client import call, connect  # noqa: E402
from sec_event_mcp.core import CONNECTORS, FALSE_POSITIVE, TRUE_POSITIVE  # noqa: E402

EXPECTED_TOOLS = {"health", "describe_schema", "generate_event", "generate_batch",
                  "poll_events", "stats", "reset"}
MARKERS = {
    "elastic": {"@timestamp", "ecs.version", "event.kind", "rule.name"},
    "splunk": {"time", "sourcetype", "index", "event"},
    "wazuh": {"timestamp", "rule", "agent", "location", "full_log"},
}
REPORT = Path(__file__).resolve().parent.parent / "results" / "smoke_test_report.json"


async def main() -> None:
    results: dict[str, object] = {}
    schemas: dict[str, set[str]] = {}
    for connector in CONNECTORS:
        async with connect(connector, "streamable-http") as session:
            tools = {t.name for t in (await session.list_tools()).tools}
            assert EXPECTED_TOOLS <= tools, f"{connector}: missing tools {EXPECTED_TOOLS - tools}"

            health = await call(session, "health")
            assert health["status"] == "ok" and health["connector"] == connector
            assert connector in health["server_name"]

            schema = await call(session, "describe_schema")
            fields = set(schema["top_level_fields"])
            schemas[connector] = fields
            assert MARKERS[connector] <= fields, f"{connector}: missing fields {MARKERS[connector] - fields}"

            resources = (await session.list_resources()).resources
            assert any(str(r.uri) == f"events://{connector}/recent" for r in resources)

            await call(session, "reset")
            event = await call(session, "generate_event", {"verdict": TRUE_POSITIVE})
            assert event["ground_truth"] == TRUE_POSITIVE and event["connector"] == connector
            assert MARKERS[connector] <= set(event["event"])

            page = await call(session, "poll_events", {"since_id": 0, "limit": 10})
            assert page["count"] == 1 and page["events"][0]["id"] == event["id"]
            assert page["remaining"] == 0

            filtered = await call(session, "poll_events", {"verdict": FALSE_POSITIVE})
            assert filtered["count"] == 0

            resource = await session.read_resource(f"events://{connector}/recent")
            body = resource.contents[0]
            assert isinstance(body, TextResourceContents)
            assert json.loads(body.text)["count"] == 1

            stats = await call(session, "stats")
            assert stats["total"] == 1 and stats["by_verdict"] == {TRUE_POSITIVE: 1}

            results[connector] = {
                "status": "pass", "tools": sorted(tools), "fields": len(fields),
                "schema": schema["schema"], "health": health["server_name"],
            }
            print(f"[PASS] {connector}: {len(tools)} tools, {len(fields)} native fields, "
                  f"generate/poll/resource/stats OK")

    assert all(a != b for a, b in [
        (schemas["elastic"], schemas["splunk"]),
        (schemas["elastic"], schemas["wazuh"]),
        (schemas["splunk"], schemas["wazuh"])]), "connectors must expose different schemas"
    print("[PASS] all three connectors expose distinct platform-native schemas")

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(results, indent=2) + "\n")
    print(f"report: {REPORT}")


if __name__ == "__main__":
    asyncio.run(main())
