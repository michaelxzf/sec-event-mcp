"""Thin MCP client helpers shared by the test and polling scripts."""
from __future__ import annotations

import json
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from mcp import ClientSession
from mcp.client.sse import sse_client
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamablehttp_client

from .config import TRANSPORTS as CONFIG_TRANSPORTS
from .config import load_settings

TRANSPORTS = CONFIG_TRANSPORTS


@asynccontextmanager
async def connect(connector: str, transport: str, host: str | None = None,
                  capture: list | None = None):
    """Yield an initialized ClientSession over the requested MCP transport."""
    settings = load_settings()
    host = host or settings["host"]
    cfg = settings["connectors"][connector]
    if transport == "stdio":
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "sec_event_mcp.server", "--connector", connector, "--transport", "stdio"],
            env={**os.environ, "PYTHONPATH": os.pathsep.join(
                filter(None, [str(Path(__file__).resolve().parent.parent),
                              os.environ.get("PYTHONPATH", "")]))},
        )
        transport_cm = stdio_client(params)
    elif transport == "sse":
        transport_cm = sse_client(f"http://{host}:{cfg['sse_port']}/sse")
    elif transport == "streamable-http":
        port = cfg["port"]
        transport_cm = streamablehttp_client(f"http://{host}:{port}/mcp")
    else:
        raise ValueError(f"unknown transport: {transport}")

    async with transport_cm as streams:
        read, write = streams[0], streams[1]
        async with ClientSession(read, write) as session:
            init = await session.initialize()
            if capture is not None:
                capture.append(init)
            yield session


async def call(session: ClientSession, name: str, args: dict[str, Any] | None = None) -> Any:
    """Call a tool and unwrap FastMCP's structured or text result."""
    result = await session.call_tool(name, args or {})
    if result.isError:
        raise RuntimeError(f"tool {name} failed: {result.content}")
    if result.structuredContent is not None:
        content = result.structuredContent
        return content.get("result", content) if isinstance(content, dict) else content
    if result.content:
        text = result.content[0].text if hasattr(result.content[0], "text") else str(result.content[0])
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text
    return None


async def poll_all(session: ClientSession, limit: int = 100) -> list[dict[str, Any]]:
    """Drain an event queue with cursor-based poll_events calls."""
    events: list[dict[str, Any]] = []
    cursor = 0
    while True:
        page = await call(session, "poll_events", {"since_id": cursor, "limit": limit})
        events.extend(page["events"])
        if not page["events"] or page["remaining"] == 0:
            break
        cursor = page["next_since_id"]
    return events
