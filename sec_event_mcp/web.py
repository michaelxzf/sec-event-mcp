"""FastAPI control plane for the security event MCP connectors.

Run with: python3 -m uvicorn sec_event_mcp.web:app --host 127.0.0.1 --port 8088
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from . import __version__, cls_client, cls_stream, ui_telemetry
from .client import TRANSPORTS, call, connect, poll_all
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from .config import (CONFIG_PATH, ROOT, endpoints, launch_plan, load_settings,
                     resolve, save_settings, validate)
from .core import (FALSE_POSITIVE, TRUE_POSITIVE, EventStore, FP_SCENARIOS,
                   TP_SCENARIOS, build_event, store_path)
from .poll_demo import run_demo

app = FastAPI(title="Security Event MCP Control Panel", version=__version__)
WEB_DIR = ROOT / "web"
app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

SCRIPTS = {
    "smoke": "scripts/smoke_test.py",
    "generate100": "scripts/generate_100.py",
    "final": "scripts/final_poll_test.py",
    "polldemo": "scripts/poll_demo.py",
}
SERVER_ACTIONS = {"start": "scripts/start_servers.sh", "stop": "scripts/stop_servers.sh"}
AUTH_REALM = 'Basic realm="Security Event MCP Control Panel"'
SESSION_COOKIE = "sec_event_mcp_session"


def session_token(password: str) -> str:
    return hmac.new(password.encode(), b"sec-event-mcp-session-v1", hashlib.sha256).hexdigest()


@app.middleware("http")
async def require_auth(request: Request, call_next):
    """Basic auth or session cookie for public exposure; fails closed if unset."""
    auth = load_settings()["web"]["auth"]
    if not auth["enabled"] or request.url.path == "/login":
        return await call_next(request)
    password = os.environ.get("SEC_EVENT_WEB_PASSWORD")
    if not password:
        return JSONResponse(status_code=503, content={"detail": "web auth is enabled but SEC_EVENT_WEB_PASSWORD is unset"})
    username = os.environ.get("SEC_EVENT_WEB_USER") or auth["username"]
    cookie = request.cookies.get(SESSION_COOKIE, "")
    if cookie and hmac.compare_digest(cookie, session_token(password)):
        return await call_next(request)
    header = request.headers.get("authorization", "")
    if not header.startswith("Basic "):
        return Response(status_code=401, headers={"WWW-Authenticate": AUTH_REALM})
    try:
        supplied_user, supplied_password = base64.b64decode(header[6:]).decode().split(":", 1)
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return Response(status_code=401, headers={"WWW-Authenticate": AUTH_REALM})
    if not (hmac.compare_digest(supplied_user, username)
            and hmac.compare_digest(supplied_password, password)):
        return Response(status_code=401, headers={"WWW-Authenticate": AUTH_REALM})
    return await call_next(request)


@app.get("/login")
async def login(token: str = "") -> Response:
    """One-click remote login: exchange the password for an HttpOnly session cookie."""
    if not load_settings()["web"]["auth"]["enabled"]:
        return RedirectResponse("/")
    password = os.environ.get("SEC_EVENT_WEB_PASSWORD", "")
    if not password or not hmac.compare_digest(token, password):
        return Response(status_code=401, headers={"WWW-Authenticate": AUTH_REALM})
    response = RedirectResponse("/", status_code=302)
    response.set_cookie(SESSION_COOKIE, session_token(password), httponly=True,
                        samesite="lax", max_age=7 * 24 * 3600)
    return response


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(WEB_DIR / "index.html")


def _scenario_catalog() -> dict[str, list[dict[str, Any]]]:
    def as_dict(items):
        return [{"name": s.name, "verdict": s.verdict, "category": s.category,
                 "action": s.action, "technique": s.technique,
                 "description": s.description, "benign_reason": s.benign_reason}
                for s in items]
    return {TRUE_POSITIVE: as_dict(TP_SCENARIOS), FALSE_POSITIVE: as_dict(FP_SCENARIOS)}


def _schemas(settings: dict[str, Any]) -> dict[str, Any]:
    result = {}
    for name in settings["connectors"]:
        sample = build_event(name, 1, settings["seed"], TRUE_POSITIVE)["event"]
        result[name] = {
            "top_level_fields": sorted(sample),
            "nested_fields": sorted(f"{k}.{sub}" for k, v in sample.items()
                                    if isinstance(v, dict) for sub in v),
            "sample": sample,
        }
    return result


def _config_view() -> dict[str, Any]:
    settings = load_settings()
    return {
        "settings": settings,
        "derived": {
            "root": str(ROOT),
            "config_path": str(CONFIG_PATH),
            "public_url": settings["web"]["public_url"],
            "web_auth": {"enabled": settings["web"]["auth"]["enabled"],
                         "username": settings["web"]["auth"]["username"]},
            "endpoints": endpoints(settings),
            "launch_plan": launch_plan(settings),
            "schemas": _schemas(settings),
            "scenarios": _scenario_catalog(),
            "verdicts": [TRUE_POSITIVE, FALSE_POSITIVE],
            "transports": list(TRANSPORTS),
            "queue_files": {name: str(store_path(name))
                            for name in settings["connectors"]},
            "scripts": SCRIPTS,
            "ui_telemetry": {"file": str(ui_telemetry.path()),
                             "settings": settings["ui_telemetry"]},
            "version": __version__,
        },
    }


@app.get("/api/config")
async def get_config() -> dict[str, Any]:
    return _config_view()


@app.put("/api/config")
async def put_config(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    try:
        save_settings(payload)
    except (ValueError, TypeError, KeyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _config_view()


@app.post("/api/config/reset")
async def reset_config() -> dict[str, Any]:
    default_path = ROOT / "config" / "settings.default.json"
    if not default_path.exists():
        raise HTTPException(status_code=404, detail="default settings file is missing")
    return await put_config(json.loads(default_path.read_text(encoding="utf-8")))


def _pid_state(settings: dict[str, Any]) -> list[dict[str, Any]]:
    pids_dir = resolve(settings["pids_dir"])
    states = []
    for item in launch_plan(settings):
        pidfile = pids_dir / f"{item['name']}.pid"
        pid = int(pidfile.read_text().strip()) if pidfile.exists() and pidfile.read_text().strip().isdigit() else None
        alive = False
        if pid:
            try:
                Path(f"/proc/{pid}").stat()
                alive = True
            except OSError:
                alive = False
        states.append({**item, "pid": pid, "alive": alive,
                       "log": str(pids_dir / f"{item['name']}.log")})
    return states


async def _mcp(connector: str, transport: str, tool: str,
               args: dict[str, Any] | None = None, timeout: float = 20) -> Any:
    settings = load_settings()
    if connector not in settings["connectors"]:
        raise HTTPException(status_code=400, detail=f"unknown connector: {connector}")
    if transport not in TRANSPORTS:
        raise HTTPException(status_code=400, detail=f"unknown transport: {transport}")
    try:
        async with asyncio.timeout(timeout):
            async with connect(connector, transport) as session:
                return await call(session, tool, args)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"MCP {connector}/{transport} {tool}: {exc}") from exc


@app.get("/api/status")
async def status() -> dict[str, Any]:
    settings = load_settings()
    servers = _pid_state(settings)

    async def connector_state(name: str, cfg: dict[str, Any]) -> dict[str, Any]:
        store = EventStore(name)
        stats = store.stats()
        health: dict[str, Any] | None = None
        error: str | None = None
        try:
            async with asyncio.timeout(8):
                async with connect(name, cfg["transport"]) as session:
                    health = await call(session, "health")
                    tools = [t.name for t in (await session.list_tools()).tools]
        except Exception as exc:
            tools = []
            error = str(exc)
        return {
            "name": name, "enabled": cfg["enabled"], "server_name": cfg["name"],
            "title": cfg["title"], "format": cfg["format"], "index": cfg["index"],
            "transport": cfg["transport"], "port": cfg["port"], "sse_port": cfg["sse_port"],
            "endpoints": endpoints(settings)[name], "queue": stats,
            "queue_file": str(store_path(name)), "tools": tools,
            "health": health, "online": health is not None, "error": error,
        }

    states = await asyncio.gather(*(connector_state(n, c) for n, c in settings["connectors"].items()))
    totals = {TRUE_POSITIVE: sum(s["queue"]["by_verdict"].get(TRUE_POSITIVE, 0) for s in states),
              FALSE_POSITIVE: sum(s["queue"]["by_verdict"].get(FALSE_POSITIVE, 0) for s in states)}
    return {
        "connectors": list(states), "servers": servers,
        "totals": {"total": sum(totals.values()), "by_verdict": totals},
        "web": settings["web"], "public_url": settings["web"]["public_url"],
        "version": __version__,
        "github_repo": settings["github_repo"],
        "reports": [p.name for p in sorted(resolve(settings["results_dir"]).glob("*.json"))]
        if resolve(settings["results_dir"]).exists() else [],
    }


@app.post("/api/generate")
async def generate(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    connector = payload.get("connector")
    transport = payload.get("transport") or load_settings()["connectors"][connector]["transport"]
    if payload.get("reset"):
        await _mcp(connector, transport, "reset")
    return await _mcp(connector, transport, "generate_batch", {
        "count": int(payload.get("count", 10)),
        "false_positive_count": int(payload.get("false_positive_count", 0)),
        "seed": int(payload.get("seed", load_settings()["seed"])),
    })


@app.post("/api/event")
async def generate_one(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    connector = payload.get("connector")
    transport = payload.get("transport") or load_settings()["connectors"][connector]["transport"]
    args = {"seed": int(payload.get("seed", load_settings()["seed"]))}
    if payload.get("verdict"):
        args["verdict"] = payload["verdict"]
    return await _mcp(connector, transport, "generate_event", args)


@app.post("/api/reset")
async def reset_queue(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    connector = payload.get("connector")
    transport = payload.get("transport") or load_settings()["connectors"][connector]["transport"]
    return await _mcp(connector, transport, "reset")


@app.post("/api/poll")
async def poll(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    connector = payload.get("connector")
    transport = payload.get("transport") or load_settings()["polling"]["transports"][connector]
    args = {
        "since_id": int(payload.get("since_id", 0)),
        "limit": int(payload.get("limit", load_settings()["polling"]["default_limit"])),
    }
    if payload.get("verdict"):
        args["verdict"] = payload["verdict"]
    try:
        async with asyncio.timeout(30):
            async with connect(connector, transport) as session:
                if payload.get("drain"):
                    events = await poll_all(session, limit=args["limit"])
                    return {"connector": connector, "transport": transport, "mode": "drain",
                            "count": len(events), "events": events,
                            "next_since_id": events[-1]["id"] if events else args["since_id"],
                            "remaining": 0}
                return {"connector": connector, "transport": transport, "mode": "page",
                        **(await call(session, "poll_events", args))}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"MCP poll {connector}/{transport}: {exc}") from exc


@app.post("/api/poll/demo")
async def poll_flow_demo() -> dict[str, Any]:
    """Trace a full MCP polling conversation and return step-by-step flow data."""
    try:
        async with asyncio.timeout(120):
            return await run_demo()
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=504, detail="poll demo timed out") from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"poll demo failed: {exc}") from exc


async def _mcp_tools(url: str) -> dict[str, Any]:
    try:
        async with asyncio.timeout(8):
            async with streamablehttp_client(url) as (read, write, _):
                async with ClientSession(read, write) as session:
                    init = await session.initialize()
                    tools = (await session.list_tools()).tools
                    return {"online": True, "url": url,
                            "server": init.serverInfo.name,
                            "tools": [{"name": t.name, "description": (t.description or "")[:200],
                                       "input_schema": t.inputSchema} for t in tools]}
    except Exception as exc:
        return {"online": False, "url": url, "error": str(exc), "tools": []}


@app.get("/api/cls/status")
async def cls_status() -> dict[str, Any]:
    cfg = load_settings()["cls"]
    port = cfg["mcp"]["port"]
    official, first_party = await asyncio.gather(
        _mcp_tools(f"http://127.0.0.1:{port}/mcp"),
        _mcp_tools(f"http://127.0.0.1:{port + 1}/mcp"))
    return {"status": cls_stream.status(),
            "config": cfg, "official_mcp": official, "first_party_mcp": first_party}


@app.post("/api/cls/ensure")
async def cls_ensure() -> dict[str, Any]:
    try:
        return await asyncio.to_thread(cls_client.ensure_resources)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/api/cls/upload")
async def cls_upload() -> dict[str, Any]:
    try:
        return await asyncio.to_thread(cls_stream.stream_once)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/api/cls/query")
async def cls_query(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    try:
        return await asyncio.to_thread(
            cls_client.search_logs,
            payload.get("query", "*"), int(payload.get("minutes", 180)),
            int(payload.get("limit", 50)), payload.get("sort", "desc"))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/api/cls/stream/{action}")
async def cls_stream_action(action: str) -> dict[str, Any]:
    if action not in ("start", "stop", "restart"):
        raise HTTPException(status_code=404, detail="unknown action")
    pids = resolve(load_settings()["pids_dir"]) / "cls-stream.pid"
    if action == "stop" and pids.exists():
        pid = int(pids.read_text().strip())
        pids.unlink(missing_ok=True)
        try:
            os.kill(pid, 15)
        except ProcessLookupError:
            pass
        return {"action": action, "stopped_pid": pid}
    if action == "restart" and pids.exists():
        pid = int(pids.read_text().strip())
        pids.unlink(missing_ok=True)
        try:
            os.kill(pid, 15)
        except ProcessLookupError:
            pass
    result = await _run(["bash", str(ROOT / "scripts/start_cls_stream.sh")], timeout=30)
    return {"action": action, **result}


@app.post("/api/cls/mcp/query")
async def cls_mcp_query(payload: dict[str, Any] = Body(default={})) -> dict[str, Any]:
    """Query CLS through the first-party MCP connector's cls_search_logs tool."""
    url = f"http://127.0.0.1:{load_settings()['cls']['mcp']['port'] + 1}/mcp"
    args = {"query": payload.get("query", "*"), "minutes": int(payload.get("minutes", 180)),
            "limit": int(payload.get("limit", 50))}
    try:
        async with asyncio.timeout(30):
            async with streamablehttp_client(url) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await call(session, "cls_search_logs", args)
                    return {"via": "MCP cls_search_logs", "url": url, "args": args,
                            "result": result}
    except Exception as exc:
        subs = getattr(exc, "exceptions", None)
        detail = "; ".join(f"{type(e).__name__}: {e}" for e in subs) if subs else f"{type(exc).__name__}: {exc}"
        raise HTTPException(status_code=502, detail=detail) from exc


@app.post("/api/ui/events")
async def record_ui_events(request: Request) -> dict[str, Any]:
    """Accept a batch of interaction metadata from the control panel."""
    try:
        payload = await request.json()
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="expected a JSON body") from exc
    records = payload.get("events", payload) if isinstance(payload, dict) else payload
    if not isinstance(records, list):
        raise HTTPException(status_code=400, detail="expected a list of interaction events")
    stored = await asyncio.to_thread(ui_telemetry.append, records)
    return {"accepted": len(stored), "last_id": stored[-1]["id"] if stored else None,
            "path": str(ui_telemetry.path())}


@app.get("/api/ui/events")
async def ui_events(limit: int = 50, action: str = "", view: str = "",
                    status: str = "", session_id: str = "") -> dict[str, Any]:
    """Read the local VM interaction store."""
    return await asyncio.to_thread(ui_telemetry.load, limit, action, view, status, session_id)


@app.get("/api/ui/stats")
async def ui_stats(minutes: int = 0) -> dict[str, Any]:
    """Aggregated measurements over the local VM interaction store."""
    return await asyncio.to_thread(ui_telemetry.stats, minutes)


@app.post("/api/ui/query")
async def ui_query(payload: dict[str, Any] = Body(default={})) -> dict[str, Any]:
    """Query UI interactions in CLS (CQL or CQL|SQL), scoped to event_type."""
    try:
        return await asyncio.to_thread(
            ui_telemetry.ui_query, payload.get("query", "event_type:ui_interaction"),
            int(payload.get("minutes", 180)), int(payload.get("limit", 50)),
            payload.get("sort", "desc"))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/api/ui/mcp/query")
async def ui_mcp_query(payload: dict[str, Any] = Body(default={})) -> dict[str, Any]:
    """Query UI interactions through the first-party CLS MCP connector."""
    url = f"http://127.0.0.1:{load_settings()['cls']['mcp']['port'] + 1}/mcp"
    args = {"query": payload.get("query", "event_type:ui_interaction"),
            "minutes": int(payload.get("minutes", 180)), "limit": int(payload.get("limit", 50))}
    try:
        async with asyncio.timeout(30):
            async with streamablehttp_client(url) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await call(session, "cls_ui_interactions", args)
                    return {"via": "MCP cls_ui_interactions", "url": url,
                            "args": args, "result": result}
    except Exception as exc:
        subs = getattr(exc, "exceptions", None)
        detail = "; ".join(f"{type(e).__name__}: {e}" for e in subs) if subs else f"{type(exc).__name__}: {exc}"
        raise HTTPException(status_code=502, detail=detail) from exc


@app.get("/api/events")
async def events(connector: str | None = None, verdict: str | None = None,
                 limit: int = 50, offset: int = 0) -> dict[str, Any]:
    settings = load_settings()
    names = [connector] if connector else list(settings["connectors"])
    if any(n not in settings["connectors"] for n in names):
        raise HTTPException(status_code=400, detail="unknown connector")
    if verdict and verdict not in (TRUE_POSITIVE, FALSE_POSITIVE):
        raise HTTPException(status_code=400, detail="unknown verdict")
    items = [e for name in names for e in EventStore(name).load()]
    if verdict:
        items = [e for e in items if e["verdict"] == verdict]
    items.sort(key=lambda e: (e["generated_at"], e["connector"], e["id"]))
    return {"total": len(items), "offset": offset, "limit": limit,
            "by_verdict": {v: sum(e["verdict"] == v for e in items)
                           for v in (TRUE_POSITIVE, FALSE_POSITIVE)},
            "items": items[offset: offset + max(1, limit)]}


@app.get("/api/reports")
async def reports() -> dict[str, Any]:
    folder = resolve(load_settings()["results_dir"])
    result = {}
    for path in sorted(folder.glob("*.json")):
        try:
            result[path.name] = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            result[path.name] = {"error": "invalid JSON"}
    return {"folder": str(folder), "reports": result}


async def _run(args: list[str], timeout: float = 180) -> dict[str, Any]:
    try:
        proc = await asyncio.create_subprocess_exec(
            *args, cwd=ROOT, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        output, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return {"command": " ".join(args), "exit_code": proc.returncode,
                "output": output.decode(errors="replace")}
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=504, detail="command timed out") from exc


@app.post("/api/test/{name}")
async def run_test(name: str) -> dict[str, Any]:
    if name not in SCRIPTS:
        raise HTTPException(status_code=404, detail="unknown test")
    return await _run([sys.executable, str(ROOT / SCRIPTS[name])])


@app.post("/api/servers/{action}")
async def servers(action: str) -> dict[str, Any]:
    if action == "restart":
        first = await _run(["bash", str(ROOT / SERVER_ACTIONS["stop"])], timeout=30)
        second = await _run(["bash", str(ROOT / SERVER_ACTIONS["start"])], timeout=30)
        return {"exit_code": second["exit_code"], "output": first["output"] + second["output"]}
    if action not in SERVER_ACTIONS:
        raise HTTPException(status_code=404, detail="unknown action")
    return await _run(["bash", str(ROOT / SERVER_ACTIONS[action])], timeout=30)


@app.get("/api/logs")
async def logs(name: str = "elastic", lines: int = 80) -> dict[str, Any]:
    folder = resolve(load_settings()["pids_dir"])
    path = folder / f"{name}.log"
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"no log for {name}")
    text = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return {"name": name, "path": str(path), "lines": text[-max(1, lines):]}
