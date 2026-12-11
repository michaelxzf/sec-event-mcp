"""One MCP connector per SIEM event format.

Usage:
    python3 -m sec_event_mcp.server --connector elastic --transport streamable-http
    python3 -m sec_event_mcp.server --connector splunk  --transport sse
    python3 -m sec_event_mcp.server --connector wazuh   --transport stdio
"""
from __future__ import annotations

import argparse
from typing import Any

from mcp.server.fastmcp import FastMCP

from . import __version__
from .core import (CONNECTORS, FALSE_POSITIVE, TRUE_POSITIVE, EventStore,
                   SCENARIOS, build_event, generate_batch as generate_batch_events)


def _check_verdict(verdict: str | None) -> str | None:
    if verdict is not None and verdict not in (TRUE_POSITIVE, FALSE_POSITIVE):
        raise ValueError(f"verdict must be {TRUE_POSITIVE} or {FALSE_POSITIVE}")
    return verdict


def create_server(connector: str, port: int | None = None) -> FastMCP:
    cfg = CONNECTORS[connector]
    store = EventStore(connector)
    server = FastMCP(
        name=cfg["name"],
        instructions=(f"{cfg['title']}. Generates labelled synthetic security events "
                      f"(true_positive / false_positive) and exposes them through "
                      f"tools and resources for detection-pipeline testing."),
        host="127.0.0.1",
        port=port or cfg["port"],
    )

    @server.tool()
    def health() -> dict[str, Any]:
        """Return connector identity, schema, queue depth and version."""
        return {
            "status": "ok",
            "connector": connector,
            "server_name": cfg["name"],
            "schema": cfg["format"],
            "index": cfg["index"],
            "version": __version__,
            "queue": store.stats(),
        }

    @server.tool()
    def describe_schema() -> dict[str, Any]:
        """Return the platform-native field names and a sample document."""
        sample = build_event(connector, 1, 20261211, TRUE_POSITIVE)["event"]
        return {
            "connector": connector,
            "schema": cfg["format"],
            "top_level_fields": sorted(sample.keys()),
            "nested_fields": sorted(f"{k}.{sub}" for k, v in sample.items()
                                    if isinstance(v, dict) for sub in v),
            "scenarios": {v: [s.name for s in items] for v, items in SCENARIOS.items()},
            "sample": sample,
        }

    @server.tool()
    def generate_event(verdict: str | None = None, seed: int = 20261211) -> dict[str, Any]:
        """Generate and queue one labelled security event.

        verdict: true_positive (genuine) or false_positive; random when omitted.
        """
        chosen = _check_verdict(verdict)
        if chosen is None:
            import random
            chosen = random.Random(f"{connector}:{seed}:{store.stats()['last_id']}").choice(
                [TRUE_POSITIVE, FALSE_POSITIVE])
        seq = store.stats()["last_id"] + 1
        return store.append([build_event(connector, seq, seed, chosen)])[0]

    @server.tool()
    def generate_batch(count: int, false_positive_count: int = 0,
                       seed: int = 20261211) -> dict[str, Any]:
        """Generate and queue `count` events with an exact false-positive count."""
        return generate_batch_events(connector, count, false_positive_count, seed)

    @server.tool()
    def poll_events(since_id: int = 0, limit: int = 50,
                    verdict: str | None = None) -> dict[str, Any]:
        """Poll queued events after `since_id`, optionally filtered by verdict."""
        return store.poll(since_id, limit, _check_verdict(verdict))

    @server.tool()
    def stats() -> dict[str, Any]:
        """Return event counts by verdict and by scenario."""
        return store.stats()

    @server.tool()
    def reset() -> dict[str, Any]:
        """Clear this connector's queue so a dataset can be reproduced exactly."""
        store.clear()
        return {"connector": connector, "status": "cleared", "stats": store.stats()}

    @server.resource(f"events://{connector}/recent")
    def recent_events() -> str:
        """Last 10 queued events as JSON (resource-based polling)."""
        import json
        return json.dumps(store.poll(limit=10), sort_keys=True)

    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="MCP security event generator connector")
    parser.add_argument("--connector", choices=sorted(CONNECTORS), required=True)
    parser.add_argument("--transport", choices=["stdio", "sse", "streamable-http"], default="stdio")
    parser.add_argument("--port", type=int, default=None)
    args = parser.parse_args()
    port = args.port or (CONNECTORS[args.connector]["sse_port"]
                         if args.transport == "sse" else CONNECTORS[args.connector]["port"])
    create_server(args.connector, port).run(transport=args.transport)


if __name__ == "__main__":
    main()
