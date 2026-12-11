"""Platform-native security event schemas: Elastic ECS, Splunk CIM/HEC, Wazuh."""
from __future__ import annotations

import random
from datetime import datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .core import Scenario

USERS = ["a.chen", "svc_backup", "root", "j.zhang", "deploy", "m.li", "admin", "svc_monitor"]
HOSTS = ["web-prod-01", "db-prod-02", "k8s-worker-07", "jump-01", "auth-svc-03", "ci-runner-11"]
EXTERNAL_IPS = ["203.0.113.77", "198.51.100.42", "192.0.2.191", "185.220.101.34", "45.83.64.12"]
INTERNAL_IPS = ["10.20.0.11", "10.20.0.42", "10.20.4.8", "172.16.3.19", "10.20.1.7"]
MITRE_NAMES = {
    "T1110": "Brute Force", "T1110.004": "Credential Stuffing", "T1059": "Command and Scripting Interpreter",
    "T1548": "Abuse Elevation Control Mechanism", "T1041": "Exfiltration Over C2 Channel",
    "T1505.003": "Web Shell", "T1021.002": "SMB/Windows Admin Shares", "T1070": "Indicator Removal",
    "T1496": "Resource Hijacking", "T1105": "Ingress Tool Transfer", "T1046": "Network Service Discovery",
    "T1071": "Application Layer Protocol", "T1078": "Valid Accounts",
}


def _context(scenario: Scenario, rng: random.Random) -> dict[str, Any]:
    external = scenario.verdict == "true_positive"
    return {
        "src": rng.choice(EXTERNAL_IPS if external else INTERNAL_IPS),
        "dst": rng.choice(INTERNAL_IPS if external else EXTERNAL_IPS),
        "src_port": rng.randint(40000, 65000),
        "dst_port": rng.choice([22, 443, 445, 80, 3389, 8088, 3333]),
        "user": rng.choice(USERS),
        "host": rng.choice(HOSTS),
        "bytes": rng.randint(2_000_000_000, 5_000_000_000),
        "attempts": rng.randint(120, 14000),
    }


def format_event(connector: str, scenario: Scenario, rng: random.Random,
                 ts: str, uid: str, verdict: str) -> dict[str, Any]:
    ctx = _context(scenario, rng)
    if connector == "elastic":
        return _elastic(scenario, ctx, ts, uid, verdict)
    if connector == "splunk":
        return _splunk(scenario, ctx, ts, uid, verdict)
    if connector == "wazuh":
        return _wazuh(scenario, ctx, ts, uid, verdict)
    raise ValueError(f"unknown connector: {connector}")


def _elastic(scenario: Scenario, c: dict[str, Any], ts: str, uid: str, verdict: str) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "@timestamp": ts,
        "ecs.version": "8.11.0",
        "event.kind": "alert",
        "event.category": [scenario.category],
        "event.action": scenario.action,
        "event.outcome": "success" if verdict == "true_positive" else "unknown",
        "event.module": "security_detection",
        "event.dataset": "security_detection.alert",
        "event.id": uid,
        "event.risk_score": rng_level(scenario.verdict),
        "rule.id": f"elastic-rule-{abs(hash(scenario.name)) % 9000 + 1000}",
        "rule.name": f"Potential {scenario.action.replace('-', ' ').title()}",
        "host.name": c["host"],
        "host.ip": [c["dst"]],
        "source.ip": c["src"],
        "source.port": c["src_port"],
        "destination.ip": c["dst"],
        "destination.port": c["dst_port"],
        "user.name": c["user"],
        "user.domain": "corp.example",
        "network.bytes": c["bytes"],
        "labels.ground_truth": verdict,
        "labels.scenario": scenario.name,
        "message": scenario.description,
    }
    if scenario.technique:
        doc["threat.technique.id"] = [scenario.technique]
        doc["threat.technique.name"] = [MITRE_NAMES.get(scenario.technique, "Unknown")]
    if scenario.benign_reason:
        doc["labels.benign_reason"] = scenario.benign_reason
    return doc


def _splunk(scenario: Scenario, c: dict[str, Any], ts: str, uid: str, verdict: str) -> dict[str, Any]:
    epoch = int(datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp())
    raw = (f"{ts} signature={scenario.action} src={c['src']} dest={c['dst']} "
           f"user={c['user']} action=allowed severity={rng_level(verdict)}")
    return {
        "time": epoch,
        "host": c["host"],
        "source": "security_detection:generator",
        "sourcetype": "_json",
        "index": "notable",
        "event": {
            "_time": ts,
            "_raw": raw,
            "signature": f"Potential {scenario.action.replace('-', ' ').title()}",
            "signature_id": uid,
            "vendor": "Tencent Cloud",
            "product": "Security Event Generator",
            "category": scenario.category,
            "action": "allowed",
            "status": "success" if verdict == "true_positive" else "unknown",
            "severity": "critical" if verdict == "true_positive" else "medium",
            "urgency": "high" if verdict == "true_positive" else "low",
            "app": "security_detection",
            "src": c["src"],
            "src_port": c["src_port"],
            "dest": c["dst"],
            "dest_port": c["dst_port"],
            "user": c["user"],
            "bytes": c["bytes"],
            "attempts": c["attempts"],
            "mitre_technique": scenario.technique,
            "ground_truth": verdict,
            "scenario": scenario.name,
            "benign_reason": scenario.benign_reason,
            "description": scenario.description,
        },
    }


def _wazuh(scenario: Scenario, c: dict[str, Any], ts: str, uid: str, verdict: str) -> dict[str, Any]:
    level = 12 if verdict == "true_positive" else 5
    alert: dict[str, Any] = {
        "timestamp": ts,
        "id": uid,
        "rule": {
            "id": str(abs(hash(scenario.name)) % 90000 + 10000),
            "level": level,
            "description": scenario.description,
            "groups": [scenario.category, "security_detection", "authentication" if scenario.category == "authentication" else "syscheck"],
            "firedtimes": 1,
        },
        "agent": {"id": f"{abs(hash(c['host'])) % 90 + 1:03d}", "name": c["host"], "ip": c["dst"]},
        "manager": {"name": "wazuh-manager-01"},
        "decoder": {"name": scenario.category, "parent": "security_detection"},
        "data": {
            "srcip": c["src"],
            "dstip": c["dst"],
            "srcport": str(c["src_port"]),
            "dstport": str(c["dst_port"]),
            "srcuser": c["user"],
            "action": scenario.action,
            "attempts": str(c["attempts"]),
        },
        "location": f"/var/ossec/logs/active-responses.log",
        "full_log": f"{ts} {c['host']} {scenario.action}: {scenario.description}",
        "labels": {"ground_truth": verdict, "scenario": scenario.name, "benign_reason": scenario.benign_reason},
    }
    if scenario.technique:
        alert["rule"]["mitre"] = {"id": [scenario.technique], "tactic": ["Defense Evasion", "Credential Access"]}
    return alert


def rng_level(verdict: str) -> int:
    return 85 if verdict == "true_positive" else 21
