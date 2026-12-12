"""Tencent Cloud CLS integration: structured upload, index setup and search.

Credentials come from TENCENTCLOUD_SECRET_ID / TENCENTCLOUD_SECRET_KEY
(loaded from config/cls.env on the VM, gitignored). No key material lives in code.
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from typing import Any

from .config import load_settings, resolve


def _sdk():
    """Work around the namespace clash between the two official Tencent SDKs."""
    import tencentcloud
    if not hasattr(tencentcloud, "__version__"):
        tencentcloud.__version__ = "SDK_PYTHON_3.1.225"
    from tencentcloud.cls.v20201016 import cls_client, models
    from tencentcloud.common import credential
    return cls_client, models, credential


def cfg() -> dict[str, Any]:
    return load_settings()["cls"]


def key_material() -> tuple[str, str]:
    sid = os.environ.get("TENCENTCLOUD_SECRET_ID", "")
    skey = os.environ.get("TENCENTCLOUD_SECRET_KEY", "")
    if not sid or not skey:
        raise RuntimeError("TENCENTCLOUD_SECRET_ID / TENCENTCLOUD_SECRET_KEY are not set (config/cls.env)")
    return sid, skey


def api_client():
    cls_client, _, credential = _sdk()
    sid, skey = key_material()
    return cls_client.ClsClient(credential.Credential(sid, skey), cfg()["region"])


def upload_client():
    from tencentcloud.log.logclient import LogClient
    sid, skey = key_material()
    return LogClient(cfg()["endpoint"], sid, skey)


def describe_topics() -> list[dict[str, Any]]:
    _, models, _ = _sdk()
    data = json.loads(api_client().DescribeTopics(models.DescribeTopicsRequest()).to_json_string())
    return data.get("Topics", [])


def describe_logsets() -> list[dict[str, Any]]:
    _, models, _ = _sdk()
    data = json.loads(api_client().DescribeLogsets(models.DescribeLogsetsRequest()).to_json_string())
    return data.get("Logsets", [])


INDEX_FIELDS = (("verdict", True), ("scenario", True), ("connector", True),
                ("uid", False), ("action", True), ("technique", True),
                ("src_ip", False), ("user", False), ("message", False),
                ("event_json", False), ("event_type", True), ("view", True),
                ("target", True), ("status", True), ("session_id", False),
                ("duration_ms", True), ("detail", False), ("client_ts", False),
                ("cursor_id", False))


def index_rule():
    _, models, _ = _sdk()
    full = models.FullTextInfo()
    full.CaseSensitive = False
    full.Tokenizer = "@&?|#()='\",;:<>[]{}/ \n\t\r\\"
    full.ContainZH = False
    kv = models.RuleKeyValueInfo()
    infos = []
    for key, sql in INDEX_FIELDS:
        value = models.ValueInfo()
        value.Type = "long" if key == "duration_ms" else "text"
        value.Tokenizer = "" if value.Type == "long" else " \n\t\r\\"
        value.SqlFlag = sql
        info = models.KeyValueInfo()
        info.Key = key
        info.Value = value
        infos.append(info)
    kv.KeyValues = infos
    rule = models.RuleInfo()
    rule.FullText = full
    rule.KeyValue = kv
    return rule


def ensure_resources() -> dict[str, Any]:
    """Idempotently create the dedicated logset, topic and index."""
    _, models, _ = _sdk()
    client = api_client()
    settings = cfg()
    logsets = describe_logsets()
    logset = next((x for x in logsets if x["LogsetName"] == settings["logset_name"]), None)
    created_logset = False
    if not logset:
        req = models.CreateLogsetRequest()
        req.LogsetName = settings["logset_name"]
        logset_id = json.loads(client.CreateLogset(req).to_json_string())["LogsetId"]
        created_logset = True
    else:
        logset_id = logset["LogsetId"]

    topics = describe_topics()
    topic = next((x for x in topics if x["TopicName"] == settings["topic_name"]), None)
    created_topic = False
    if not topic:
        req = models.CreateTopicRequest()
        req.LogsetId = logset_id
        req.TopicName = settings["topic_name"]
        req.Period = settings.get("period", 7)
        req.BizType = 0
        topic_id = json.loads(client.CreateTopic(req).to_json_string())["TopicId"]
        created_topic = True
    else:
        topic_id = topic["TopicId"]

    index = None
    try:
        idx_req = models.DescribeIndexRequest()
        idx_req.TopicId = topic_id
        index = json.loads(client.DescribeIndex(idx_req).to_json_string())
    except Exception:
        index = None
    created_index = False
    updated_index = False
    if not index or not index.get("Rule"):
        idx = models.CreateIndexRequest()
        idx.TopicId = topic_id
        idx.Rule = index_rule()
        idx.Status = True
        idx.IncludeInternalFields = True
        idx.MetadataFlag = 1
        client.CreateIndex(idx)
        created_index = True
    else:
        existing = {k.get("Key") for k in (index["Rule"].get("KeyValue") or {}).get("KeyValues", [])}
        missing = {key for key, _ in INDEX_FIELDS} - existing
        if missing:
            idx = models.ModifyIndexRequest()
            idx.TopicId = topic_id
            idx.Rule = index_rule()
            idx.Status = True
            idx.IncludeInternalFields = True
            idx.MetadataFlag = 1
            client.ModifyIndex(idx)
            updated_index = True
    return {"logset_id": logset_id, "topic_id": topic_id,
            "created_logset": created_logset, "created_topic": created_topic,
            "created_index": created_index, "updated_index": updated_index,
            "indexed_fields": [key for key, _ in INDEX_FIELDS],
            "region": settings["region"], "endpoint": settings["endpoint"]}


def flatten(event: dict[str, Any]) -> dict[str, str]:
    """Flatten an envelope + native document into CLS key-value string fields."""
    doc = event["event"]
    c = event["connector"]
    out: dict[str, str] = {
        "cursor_id": str(event["id"]), "connector": c, "uid": event["uid"],
        "verdict": event["verdict"], "ground_truth": event["ground_truth"],
        "scenario": event["scenario"], "generated_at": event["generated_at"],
        "event_json": json.dumps(doc, separators=(",", ":"), sort_keys=True),
    }
    if c == "elastic":
        out.update({"message": doc.get("message", ""), "action": doc.get("event.action", ""),
                    "technique": ",".join(doc.get("threat.technique.id", [])),
                    "src_ip": doc.get("source.ip", ""), "dst_ip": doc.get("destination.ip", ""),
                    "user": doc.get("user.name", ""), "host": doc.get("host.name", ""),
                    "benign_reason": doc.get("labels.benign_reason", "") or ""})
    elif c == "splunk":
        payload = doc["event"]
        out.update({"message": payload.get("description", ""), "action": payload.get("action", ""),
                    "technique": payload.get("mitre_technique", "") or "",
                    "src_ip": payload.get("src", ""), "dst_ip": payload.get("dest", ""),
                    "user": payload.get("user", ""), "host": doc.get("host", ""),
                    "benign_reason": payload.get("benign_reason", "") or ""})
    else:
        out.update({"message": doc["rule"].get("description", ""),
                    "action": doc["data"].get("action", ""),
                    "technique": ",".join(doc["rule"].get("mitre", {}).get("id", [])),
                    "src_ip": doc["data"].get("srcip", ""), "dst_ip": doc["data"].get("dstip", ""),
                    "user": doc["data"].get("srcuser", ""), "host": doc["agent"].get("name", ""),
                    "benign_reason": (doc["labels"].get("benign_reason") or "")})
    return {k: str(v) for k, v in out.items() if v is not None}


def _epoch_ms(value: str) -> int:
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000)


def flatten_ui(record: dict[str, Any]) -> dict[str, str]:
    """Flatten a UI interaction record into CLS key-value string fields."""
    out = {
        "event_type": "ui_interaction", "connector": "web-ui",
        "uid": f"ui-{record['id']:06d}", "cursor_id": str(record["id"]),
        "action": record.get("action", ""), "view": record.get("view", ""),
        "target": record.get("target", ""), "status": record.get("status", ""),
        "session_id": record.get("session_id", ""),
        "duration_ms": str(record.get("duration_ms", 0)),
        "detail": record.get("detail", ""), "client_ts": record.get("client_ts", ""),
        "generated_at": record["ts"],
        "message": f"{record.get('action', '')} {record.get('target', '')}".strip(),
        "event_json": json.dumps(record, separators=(",", ":"), sort_keys=True),
    }
    return {k: str(v) for k, v in out.items() if v is not None}


def upload_records(records: list[dict[str, Any]], flatten_fn, filename: str,
                   time_key: str, topic_id: str | None = None) -> dict[str, Any]:
    """Upload any record batch via the official /structuredlog SDK (protobuf LogGroupList)."""
    from tencentcloud.log.cls_pb2 import LogGroupList
    if not records:
        return {"uploaded": 0, "request_id": None}
    groups = LogGroupList()
    group = groups.logGroupList.add()
    group.filename = filename
    group.source = cfg().get("source", "43.173.160.204")
    tag = group.logTags.add()
    tag.key = "project"
    tag.value = "sec-event-mcp"
    for record in records:
        log = group.logs.add()
        log.time = _epoch_ms(record[time_key])
        for key, value in flatten_fn(record).items():
            content = log.contents.add()
            content.key = key
            content.value = value
    response = upload_client().put_log_raw(topic_id or cfg()["topic_id"], groups)
    return {"uploaded": len(records), "request_id": response.get_request_id(),
            "topic_id": topic_id or cfg()["topic_id"]}


def upload_events(events: list[dict[str, Any]], topic_id: str | None = None) -> dict[str, Any]:
    """Upload generated security events into CLS."""
    return upload_records(events, flatten, "sec-event-mcp.jsonl", "generated_at", topic_id)


def upload_ui_events(records: list[dict[str, Any]], topic_id: str | None = None) -> dict[str, Any]:
    """Upload UI interaction measurements into the same CLS topic."""
    return upload_records(records, flatten_ui, "ui-interactions.jsonl", "ts", topic_id)


def search_logs(query: str = "*", minutes: int = 60, limit: int = 100,
                sort: str = "desc", topic_id: str | None = None) -> dict[str, Any]:
    """Query CLS with the SearchLog API (CQL syntax, millisecond window)."""
    _, models, _ = _sdk()
    req = models.SearchLogRequest()
    now = int(time.time() * 1000)
    req.From = now - max(1, minutes) * 60 * 1000
    req.To = now + 60 * 1000
    req.TopicId = topic_id or cfg()["topic_id"]
    req.QueryString = query or "*"
    req.QuerySyntax = 1
    req.Limit = min(max(1, limit), 1000)
    req.Sort = sort
    data = json.loads(api_client().SearchLog(req).to_json_string())
    results = []
    for item in data.get("Results", []):
        if item.get("LogJson"):
            try:
                results.append({"time": item.get("Time"), "log": json.loads(item["LogJson"])})
            except json.JSONDecodeError:
                results.append({"time": item.get("Time"), "log": item["LogJson"]})
        elif item.get("Contents"):
            results.append({"time": item.get("Time"),
                            "log": {c["Key"]: c["Value"] for c in item["Contents"]}})
    return {"query": req.QueryString, "from": req.From, "to": req.To,
            "topic_id": req.TopicId, "count": len(results), "results": results,
            "analysis": data.get("AnalysisResults", []), "list_over": data.get("ListOver", True),
            "request_id": data.get("RequestId")}
