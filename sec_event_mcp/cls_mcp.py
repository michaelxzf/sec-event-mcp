"""First-party MCP connector for querying Tencent Cloud CLS.

Complements the official Tencent `cls-mcp-server` (query-only) with streaming
awareness. Runs as a normal MCP server over stdio / sse / streamable-http.
"""
from __future__ import annotations

import argparse
from typing import Any

from mcp.server.fastmcp import FastMCP

from . import cls_client, cls_stream
from .config import load_settings


def create_server(port: int | None = None) -> FastMCP:
    cfg = load_settings()["cls"]
    server = FastMCP(
        name="sec-events-cls-query",
        instructions=("Query synthetic security events stored in Tencent Cloud CLS, "
                      "inspect the topic index, and check/trigger the auto-stream."),
        host="127.0.0.1", port=port or cfg["mcp"]["port"] + 1,
    )

    @server.tool()
    def health() -> dict[str, Any]:
        """Return CLS connector configuration and credential availability."""
        return {"status": "ok", "name": "sec-events-cls-query", "region": cfg["region"],
                "topic_id": cfg["topic_id"], "endpoint": cfg["endpoint"],
                "official_mcp_port": cfg["mcp"]["port"],
                "credentials": cls_stream._has_creds()}

    @server.tool()
    def cls_search_logs(query: str = "*", minutes: int = 180,
                        limit: int = 50, sort: str = "desc") -> dict[str, Any]:
        """Search CLS logs with a CQL or CQL|SQL query (e.g. verdict:false_positive)."""
        return cls_client.search_logs(query, minutes, limit, sort)

    @server.tool()
    def cls_describe_topics() -> dict[str, Any]:
        """List CLS topics visible to the configured account and region."""
        return {"region": cfg["region"],
                "topics": [{k: t.get(k) for k in ("TopicId", "TopicName", "LogsetId", "Period")}
                           for t in cls_client.describe_topics()]}

    @server.tool()
    def cls_describe_index() -> dict[str, Any]:
        """Return the index configuration (full-text and key-value fields) for the topic."""
        _, models, _ = cls_client._sdk()
        req = models.DescribeIndexRequest()
        req.TopicId = cfg["topic_id"]
        import json
        data = json.loads(cls_client.api_client().DescribeIndex(req).to_json_string())
        rule = data.get("Rule", {})
        return {"topic_id": cfg["topic_id"], "status": data.get("Status"),
                "full_text": rule.get("FullText"),
                "key_values": [k.get("Key") for k in (rule.get("KeyValue") or {}).get("KeyValues", [])]}

    @server.tool()
    def cls_stream_status() -> dict[str, Any]:
        """Return auto-stream cursors, uploaded count, pending events and last error."""
        return cls_stream.status()

    @server.tool()
    def cls_stream_once() -> dict[str, Any]:
        """Upload all events pending since the last cursor to CLS."""
        return cls_stream.stream_once()

    @server.tool()
    def cls_ensure_resources() -> dict[str, Any]:
        """Create the logset/topic/index if missing (idempotent)."""
        return cls_client.ensure_resources()

    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="CLS query MCP connector")
    parser.add_argument("--transport", choices=["stdio", "sse", "streamable-http"], default="stdio")
    parser.add_argument("--port", type=int, default=None)
    args = parser.parse_args()
    create_server(args.port).run(transport=args.transport)


if __name__ == "__main__":
    main()
