"""Cursor-based auto-stream of generated security events into Tencent Cloud CLS."""
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone
from typing import Any

from . import cls_client, ui_telemetry
from .config import load_settings, resolve
from .core import EventStore


def state_path():
    return resolve(load_settings()["cls"]["state_file"])


def default_state() -> dict[str, Any]:
    return {"cursors": {}, "uploaded": 0, "last_run": None, "last_upload": None,
            "ui_cursor": 0, "ui_uploaded": 0, "last_ui_upload": None,
            "last_error": None, "runs": 0, "requests": []}


def read_state() -> dict[str, Any]:
    path = state_path()
    if not path.exists():
        return default_state()
    try:
        return {**default_state(), **json.loads(path.read_text(encoding="utf-8"))}
    except (json.JSONDecodeError, OSError):
        return default_state()


def write_state(state: dict[str, Any]) -> None:
    path = state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def status() -> dict[str, Any]:
    cfg = load_settings()["cls"]
    state = read_state()
    queues = {}
    for name in load_settings()["connectors"]:
        queues[name] = {"queued": EventStore(name).stats()["total"],
                        "cursor": state["cursors"].get(name, 0)}
    return {
        "enabled": cfg["enabled"], "auto_stream": cfg["auto_stream"],
        "region": cfg["region"], "endpoint": cfg["endpoint"],
        "topic_id": cfg["topic_id"], "topic_name": cfg["topic_name"],
        "poll_interval_seconds": cfg["poll_interval_seconds"], "batch_size": cfg["batch_size"],
        "uploaded": state["uploaded"], "cursors": state["cursors"], "queues": queues,
        "pending": sum(max(0, q["queued"] - q["cursor"]) for q in queues.values()),
        "last_run": state["last_run"], "last_upload": state["last_upload"],
        "last_error": state["last_error"], "runs": state["runs"],
        "recent_requests": state["requests"][-10:],
        "ui": {"enabled": load_settings()["ui_telemetry"]["enabled"],
               "path": str(ui_telemetry.path()),
               "local": ui_telemetry.load(limit=1)["total"],
               "cursor": state["ui_cursor"], "uploaded": state["ui_uploaded"],
               "pending": max(0, ui_telemetry.load(limit=1)["total"] - state["ui_cursor"]),
               "last_upload": state["last_ui_upload"]},
        "credentials": _has_creds(),
    }


def _has_creds() -> bool:
    import os
    return bool(os.environ.get("TENCENTCLOUD_SECRET_ID") and os.environ.get("TENCENTCLOUD_SECRET_KEY"))


def _stream_ui(state: dict[str, Any], cfg: dict[str, Any]) -> int:
    """Upload locally stored UI interactions after the UI cursor."""
    if not cfg["enabled"] or not load_settings()["ui_telemetry"]["enabled"]:
        return 0
    cursor = state["ui_cursor"]
    uploaded = 0
    while True:
        page = ui_telemetry.poll(cursor, int(cfg["batch_size"]))
        if not page["records"]:
            break
        result = cls_client.upload_ui_events(page["records"])
        cursor = page["records"][-1]["id"]
        state["ui_cursor"] = cursor
        uploaded += result["uploaded"]
        state["requests"].append({"connector": "web-ui", "count": result["uploaded"],
                                  "request_id": result["request_id"], "at": state["last_run"]})
        if page["remaining"] == 0:
            break
    if uploaded:
        state["last_ui_upload"] = state["last_run"]
    return uploaded


def stream_once() -> dict[str, Any]:
    """Upload every event after the per-connector cursor; return a run summary."""
    cfg = load_settings()["cls"]
    state = read_state()
    state["runs"] += 1
    state["last_run"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    uploaded = 0
    ui_uploaded = 0
    try:
        for name in load_settings()["connectors"]:
            store = EventStore(name)
            cursor = state["cursors"].get(name, 0)
            if store.stats()["last_id"] < cursor:
                cursor = 0  # queue was reset; start from the beginning again
                state["cursors"][name] = 0
            while True:
                page = store.poll(cursor, int(cfg["batch_size"]))
                if not page["events"]:
                    break
                result = cls_client.upload_events(page["events"])
                cursor = page["events"][-1]["id"]
                state["cursors"][name] = cursor
                uploaded += result["uploaded"]
                state["requests"].append({"connector": name, "count": result["uploaded"],
                                          "request_id": result["request_id"],
                                          "at": state["last_run"]})
                if page["remaining"] == 0:
                    break
        ui_uploaded = _stream_ui(state, cfg)
        state["uploaded"] += uploaded
        state["ui_uploaded"] += ui_uploaded
        if uploaded:
            state["last_upload"] = state["last_run"]
        state["last_error"] = None
    except Exception as exc:
        state["last_error"] = str(exc)
        raise
    finally:
        state["requests"] = state["requests"][-50:]
        write_state(state)
    return {"uploaded": uploaded, "cursors": state["cursors"],
            "ui_uploaded": ui_uploaded, "ui_cursor": state["ui_cursor"],
            "total_uploaded": state["uploaded"], "last_error": state["last_error"]}


def main() -> None:
    parser = argparse.ArgumentParser(description="Stream generated events to CLS")
    parser.add_argument("--once", action="store_true", help="upload pending events once and exit")
    parser.add_argument("--status", action="store_true", help="print stream status and exit")
    args = parser.parse_args()
    if args.status:
        print(json.dumps(status(), indent=2))
        return
    if args.once:
        print(json.dumps(stream_once(), indent=2))
        return
    interval = int(load_settings()["cls"]["poll_interval_seconds"])
    print(f"CLS auto-stream started (interval {interval}s, topic {load_settings()['cls']['topic_id']})", flush=True)
    while True:
        try:
            result = stream_once()
            if result["uploaded"] or result["ui_uploaded"]:
                print(f"uploaded {result['uploaded']} events + {result['ui_uploaded']} UI interactions "
                      f"(total {result['total_uploaded']})", flush=True)
        except Exception as exc:
            print(f"upload failed: {exc}", flush=True)
        time.sleep(interval)


if __name__ == "__main__":
    main()
