#!/usr/bin/env python3
"""Correlate security events with benign context and rule out plausible false positives.

Deterministic expert-system logic (no model calls, no network access to AI services).
Ground-truth labels are used ONLY for the evaluation block at the end, never as features.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import random
import re
import sys
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

BENIGN_LANGUAGE = re.compile(
    r"approved|allowlist|allow-list|registered scanner|qualys|change window|helpdesk|ticket "
    r"|backup|offsite|scheduled|ci runner|jenkins|build account|red-team|red team|pentest "
    r"|health probe|load balancer|rotated credential|integration-test|test fixture|staging "
    r"|dns-over-https|endpoint policy|clock skew|vpn exit|internal os mirror|patch tuesday "
    r"|signed package|corporate|by design|no filesystem writes|usual corporate", re.I)
HIGH_RISK = {"T1059", "T1505.003", "T1548", "T1041", "T1105", "T1078", "T1021", "T1496"}
EXCLUDED_FEATURES = ("verdict", "ground_truth", "labels.ground_truth", "labels.scenario")


def flatten(item: dict) -> dict:
    """Normalize the three native formats into correlation features."""
    doc, connector = item["event"], item["connector"]
    out = {"uid": item["uid"], "connector": connector, "scenario": item["scenario"],
           "generated_at": item["generated_at"], "action": "", "technique": "",
           "src_ip": "", "dst_ip": "", "user": "", "host": "", "message": "",
           "benign_reason": "", "ground_truth": item["ground_truth"]}
    if connector == "elastic":
        out.update({"message": doc.get("message", ""), "action": doc.get("event.action", ""),
                    "technique": ",".join(doc.get("threat.technique.id", [])),
                    "src_ip": doc.get("source.ip", ""), "dst_ip": doc.get("destination.ip", ""),
                    "user": doc.get("user.name", ""), "host": doc.get("host.name", ""),
                    "benign_reason": doc.get("labels.benign_reason", "") or ""})
    elif connector == "splunk":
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
                    "benign_reason": (doc.get("labels") or {}).get("benign_reason", "") or ""})
    return {k: str(v) for k, v in out.items()}


def epoch_ms(value: str) -> int:
    try:
        return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000)
    except (TypeError, ValueError):
        return 0


def load_events(args) -> tuple[list[dict], str]:
    if args.input:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        items = data if isinstance(data, list) else (data.get("items") or [])
        return items, f"file:{args.input}"
    if args.source == "local":
        items = []
        for path in sorted(Path(args.data_dir).glob("*/events.jsonl")):
            for line in path.read_text(encoding="utf-8").splitlines():
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return items, f"local:{args.data_dir}"
    password = os.environ.get("SEC_EVENT_WEB_PASSWORD", "")
    if not password:
        raise SystemExit("SEC_EVENT_WEB_PASSWORD is not set; use --input or --source local instead")
    url = f"{args.base_url.rstrip('/')}/api/events?limit=1000"
    token = base64.b64encode(f"{args.user}:{password}".encode()).decode()
    request = urllib.request.Request(url, headers={"Authorization": f"Basic {token}"})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = json.load(response)
    return data["items"], f"api:{url}"


def correlate(items: list[dict], threshold: float, window_minutes: int,
              mask_rate: float = 0.0, seed: int = 20261211) -> dict:
    events = [flatten(i) for i in items]
    # Ablation: simulate analyst context missing on a subset, so correlation must carry the signal.
    rng = random.Random(seed)
    masked_uids = set()
    if mask_rate > 0:
        for event in events:
            if event["benign_reason"] and rng.random() < mask_rate:
                event["benign_reason"] = ""
                masked_uids.add(event["uid"])
    by_signature = defaultdict(list)
    by_src = defaultdict(list)
    for event in events:
        by_signature[(event["action"], event["technique"])].append(event)
        if event["src_ip"]:
            by_src[event["src_ip"]].append(event)
    window_ms = window_minutes * 60 * 1000
    rulings = []
    for event in events:
        signature = (event["action"], event["technique"])
        group = by_signature[signature]
        context_peers = [p for p in group if p["benign_reason"] and p["uid"] != event["uid"]]
        nearby = [p for p in by_src.get(event["src_ip"], [])
                  if p["uid"] != event["uid"] and abs(epoch_ms(p["generated_at"]) - epoch_ms(event["generated_at"])) <= window_ms]
        signals = []

        def add(name, weight, evidence, direction=None):
            if weight:
                signals.append({"name": name, "weight": round(weight, 2),
                                "direction": direction or ("benign" if weight > 0 else "malicious"),
                                "evidence": evidence})

        if event["benign_reason"]:
            add("explicit_benign_context", 4.0, event["benign_reason"])
        if BENIGN_LANGUAGE.search(f"{event['benign_reason']} {event['message']}"):
            add("allowlist_language", 1.5, "benign operational language in context or alert message")

        correlated, correlated_uids, seen_reasons = 0.0, [], set()
        for peer in context_peers:
            if peer["benign_reason"] in seen_reasons:
                continue
            seen_reasons.add(peer["benign_reason"])
            correlated += 1.0
            correlated_uids.append(peer["uid"])
            if peer["src_ip"] == event["src_ip"]:
                correlated += 0.6
            if peer["user"] == event["user"] or peer["host"] == event["host"]:
                correlated += 0.6
        correlated = min(correlated, 3.0)
        if correlated:
            add("correlated_benign_context", correlated,
                f"{len(correlated_uids)} peer(s) share {signature[0]}/{signature[1]} with benign context")
        ratio = len([p for p in group if p["benign_reason"]]) / len(group) if group else 0
        if ratio:
            add("signature_group_context_ratio", 2.0 * ratio,
                f"{len([p for p in group if p['benign_reason']])}/{len(group)} alerts of this signature carry benign context")
        if event["technique"] in HIGH_RISK:
            add("high_risk_technique", -1.5, f"MITRE {event['technique']} is high risk")
        if not event["benign_reason"] and not correlated_uids:
            add("no_context_or_correlation", -0.8, "no explicit context and no correlated benign peer")
        connectors = {p["connector"] for p in group}
        if len(connectors) > 1 and ratio == 0:
            add("cross_source_without_context", -0.8,
                f"signature seen in {len(connectors)} connectors with no benign context")

        score = round(sum(s["weight"] for s in signals), 2)
        prediction = "false_positive" if score >= threshold else "true_positive"
        confidence = round(min(0.99, 0.5 + abs(score - threshold) / 6), 3)
        benign = [s for s in signals if s["direction"] == "benign"]
        if prediction == "false_positive":
            narrative = ("Ruled out plausibly: " + "; ".join(s["evidence"] for s in benign[:3])
                         + f". Correlated {len(correlated_uids)} peer alert(s); net evidence score {score} "
                           f"vs threshold {threshold}.")
        else:
            narrative = ("Kept as genuinely suspicious: benign evidence is insufficient "
                         f"(score {score} vs threshold {threshold}); "
                         + ("; ".join(s["evidence"] for s in signals if s["direction"] == "malicious")[:220] or "no decisive context"))
        rulings.append({
            "uid": event["uid"], "connector": event["connector"], "scenario": event["scenario"],
            "action": event["action"], "technique": event["technique"],
            "src_ip": event["src_ip"], "dst_ip": event["dst_ip"], "user": event["user"],
            "host": event["host"], "message": event["message"],
            "benign_reason": event["benign_reason"], "generated_at": event["generated_at"],
            "prediction": prediction, "confidence": confidence, "score": score,
            "context_masked": event["uid"] in masked_uids,
            "signals": signals, "correlated_uids": correlated_uids,
            "nearby_uids": [p["uid"] for p in nearby[:10]],
            "signature_group_size": len(group), "signature_group_context_ratio": round(ratio, 3),
            "rationale": narrative,
            "ground_truth": event["ground_truth"],  # evaluation only
        })

    ruled = [r for r in rulings if r["prediction"] == "false_positive"]
    correct = [r for r in ruled if r["ground_truth"] == "false_positive"]
    fp_total = sum(r["ground_truth"] == "false_positive" for r in rulings)
    signatures = {f"{k[0]}/{k[1]}": {"size": len(v),
                  "with_context": sum(bool(p["benign_reason"]) for p in v),
                  "connectors": sorted({p["connector"] for p in v})}
                  for k, v in by_signature.items()}
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "threshold": threshold, "window_minutes": window_minutes,
        "masked_context_uids": sorted(masked_uids),
        "features_excluded": list(EXCLUDED_FEATURES),
        "total": len(rulings), "rulings": rulings, "signatures": signatures,
        "summary": {
            "ruled_out": len(ruled), "kept": len(rulings) - len(ruled),
            "evaluation_only": {
                "precision": round(len(correct) / len(ruled), 3) if ruled else 0,
                "recall": round(len(correct) / fp_total, 3) if fp_total else 0,
                "genuine_wrongly_ruled_out": len(ruled) - len(correct),
                "false_positives_in_dataset": fp_total,
            },
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Correlate events and rule out plausible false positives")
    parser.add_argument("--source", choices=["api", "local"], default="api")
    parser.add_argument("--base-url", default="http://43.173.160.204:8088")
    parser.add_argument("--user", default="mike")
    parser.add_argument("--data-dir", default="data")
    parser.add_argument("--input", help="JSON file with an /api/events response or an items array")
    parser.add_argument("--threshold", type=float, default=4.0)
    parser.add_argument("--window-minutes", type=int, default=60)
    parser.add_argument("--mask-context-rate", type=float, default=0.0,
                        help="ablation: fraction of explicit benign contexts hidden to test correlation")
    parser.add_argument("--seed", type=int, default=20261211)
    parser.add_argument("--output", default="results/fp_correlation.json")
    args = parser.parse_args()
    items, source = load_events(args)
    if not items:
        raise SystemExit("no events found")
    report = correlate(items, args.threshold, args.window_minutes,
                       args.mask_context_rate, args.seed)
    report["source"] = source
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    summary = report["summary"]
    print(f"source: {source} · {report['total']} events · {len(report['signatures'])} signatures")
    print(f"ruled out {summary['ruled_out']}, kept {summary['kept']} (threshold {args.threshold})")
    print("evaluation only:", json.dumps(summary["evaluation_only"]))
    print(f"report: {out}")


if __name__ == "__main__":
    main()
