"""Single source of truth for every configurable setting in the project."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = Path(os.environ.get("SEC_EVENT_CONFIG", ROOT / "config" / "settings.json"))
TRANSPORTS = ("stdio", "sse", "streamable-http")

DEFAULTS: dict[str, Any] = {
    "project": "sec-event-mcp",
    "version": "1.0.0",
    "github_repo": "https://github.com/michaelxzf/sec-event-mcp",
    "host": "127.0.0.1",
    "data_dir": "data",
    "results_dir": "results",
    "pids_dir": ".pids",
    "seed": 20261211,
    "web": {"host": "127.0.0.1", "port": 8088, "public_url": "",
            "auth": {"enabled": False, "username": "admin"}},
    "transports": list(TRANSPORTS),
    "tools": ["health", "describe_schema", "generate_event", "generate_batch",
              "poll_events", "stats", "reset"],
    "resources": ["events://<connector>/recent"],
    "connectors": {},
    "cls": {"enabled": False, "region": "ap-guangzhou",
            "endpoint": "https://ap-guangzhou.cls.tencentcs.com",
            "logset_name": "sec-event-mcp-logset", "topic_name": "sec-event-mcp-events",
            "topic_id": "", "period": 7, "source": "127.0.0.1",
            "auto_stream": False, "poll_interval_seconds": 10, "batch_size": 100,
            "state_file": "data/cls_stream_state.json",
            "mcp": {"port": 9100, "package": "cls-mcp-server@latest"}},
    "generation": {"total": 100, "false_positive": 33, "true_positive": 67,
                   "plan": {}, "false_positive_per_connector": {}},
    "ui_telemetry": {"enabled": True, "file": "data/ui_interactions.jsonl",
                     "batch_size": 100, "flush_ms": 1000, "capture_api": True},
    "polling": {"default_limit": 50, "page_sizes": {}, "transports": {}},
}


def _merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_settings() -> dict[str, Any]:
    """Load settings.json merged over the built-in defaults."""
    override = json.loads(CONFIG_PATH.read_text(encoding="utf-8")) if CONFIG_PATH.exists() else {}
    return _merge(DEFAULTS, override)


def resolve(path: str | Path) -> Path:
    value = Path(path)
    return value if value.is_absolute() else ROOT / value


def validate(settings: dict[str, Any]) -> None:
    """Reject inconsistent settings before they are written to disk."""
    connectors = settings["connectors"]
    if not connectors:
        raise ValueError("at least one connector is required")
    used_ports: set[int] = set()
    for name, cfg in connectors.items():
        for key in ("name", "title", "format", "index", "transport", "port", "sse_port", "enabled"):
            if key not in cfg:
                raise ValueError(f"connectors.{name}.{key} is missing")
        if cfg["transport"] not in TRANSPORTS:
            raise ValueError(f"connectors.{name}.transport must be one of {TRANSPORTS}")
        for key in ("port", "sse_port"):
            port = cfg[key]
            if not isinstance(port, int) or not 1024 <= port <= 65535:
                raise ValueError(f"connectors.{name}.{key} must be an integer port in 1024..65535")
            if port in used_ports:
                raise ValueError(f"port {port} is used more than once")
            used_ports.add(port)

    gen = settings["generation"]
    plan, per_connector = gen["plan"], gen["false_positive_per_connector"]
    if set(plan) != set(connectors) or set(per_connector) != set(connectors):
        raise ValueError("generation plan keys must match the connector keys")
    if sum(plan.values()) != gen["total"]:
        raise ValueError("generation.total must equal the sum of generation.plan")
    if sum(per_connector.values()) != gen["false_positive"]:
        raise ValueError("generation.false_positive must equal the sum of false_positive_per_connector")
    if gen["true_positive"] != gen["total"] - gen["false_positive"]:
        raise ValueError("generation.true_positive must equal total - false_positive")
    for name, count in plan.items():
        if not isinstance(count, int) or not 0 <= per_connector[name] <= count:
            raise ValueError(f"generation.false_positive_per_connector.{name} must be within 0..{count}")

    polling = settings["polling"]
    if not isinstance(polling["default_limit"], int) or polling["default_limit"] < 1:
        raise ValueError("polling.default_limit must be a positive integer")
    if set(polling["page_sizes"]) != set(connectors) or set(polling["transports"]) != set(connectors):
        raise ValueError("polling page_sizes/transports keys must match the connector keys")
    for name in connectors:
        if polling["transports"][name] not in TRANSPORTS:
            raise ValueError(f"polling.transports.{name} must be one of {TRANSPORTS}")
        if not isinstance(polling["page_sizes"][name], int) or polling["page_sizes"][name] < 1:
            raise ValueError(f"polling.page_sizes.{name} must be a positive integer")
    if not isinstance(settings["seed"], int):
        raise ValueError("seed must be an integer")
    telemetry = settings["ui_telemetry"]
    for key in ("batch_size", "flush_ms"):
        if not isinstance(telemetry[key], int) or telemetry[key] < 1:
            raise ValueError(f"ui_telemetry.{key} must be a positive integer")
    if not isinstance(telemetry["file"], str) or not telemetry["file"]:
        raise ValueError("ui_telemetry.file is required")
    web_port = settings["web"]["port"]
    if not isinstance(web_port, int) or not 1024 <= web_port <= 65535:
        raise ValueError("web.port must be an integer port in 1024..65535")
    auth = settings["web"]["auth"]
    if auth["enabled"] and not auth["username"]:
        raise ValueError("web.auth.username is required when auth is enabled")
    if auth["enabled"] and not os.environ.get("SEC_EVENT_WEB_PASSWORD"):
        raise ValueError("SEC_EVENT_WEB_PASSWORD must be set when web.auth.enabled is true")


def save_settings(settings: dict[str, Any]) -> dict[str, Any]:
    """Validate, persist atomically and return the effective settings."""
    merged = _merge(DEFAULTS, settings)
    validate(merged)
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    temp = CONFIG_PATH.with_suffix(".json.tmp")
    temp.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
    temp.replace(CONFIG_PATH)
    return load_settings()


def endpoints(settings: dict[str, Any] | None = None) -> dict[str, dict[str, str]]:
    """Derived MCP endpoint URLs for every connector transport."""
    settings = settings or load_settings()
    host = settings["host"]
    return {
        name: {
            "streamable-http": f"http://{host}:{cfg['port']}/mcp",
            "sse": f"http://{host}:{cfg['sse_port']}/sse",
            "stdio": f"python3 -m sec_event_mcp.server --connector {name} --transport stdio",
        }
        for name, cfg in settings["connectors"].items()
    }


def launch_plan(settings: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Server processes needed for the configured transports."""
    settings = settings or load_settings()
    plan: list[dict[str, Any]] = []
    for name, cfg in settings["connectors"].items():
        if not cfg["enabled"]:
            continue
        plan.append({"name": name, "connector": name, "transport": cfg["transport"],
                     "port": cfg["port"] if cfg["transport"] == "streamable-http" else cfg["sse_port"]})
        polled_via = settings["polling"]["transports"].get(name)
        if polled_via in ("sse", "streamable-http") and polled_via != cfg["transport"]:
            plan.append({"name": f"{name}-{polled_via}", "connector": name,
                         "transport": polled_via,
                         "port": cfg["port"] if polled_via == "streamable-http" else cfg["sse_port"]})
    cls = settings.get("cls", {})
    if cls.get("enabled"):
        port = cls["mcp"]["port"] + 1
        plan.append({"name": "cls-mcp", "connector": "cls", "transport": "streamable-http",
                     "port": port,
                     "command": f"python3 -m sec_event_mcp.cls_mcp --transport streamable-http --port {port}"})
    return plan
