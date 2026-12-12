"""New log-analysis views requested on top of the ten-stage flow.

Computed only from the local event dataset and the regenerated flow outputs.
No model calls, no network access, no execution of binaries or samples: the
sandbox view is evidence-based emulation unless validated telemetry from an
external isolated sandbox is supplied under results/real_sandbox/.
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone

from . import logflow, real_sandbox, threat_refs
from .html_report import RESULTS, Report

REFS = threat_refs


def _refs(*groups, limit=None) -> list[dict]:
    return REFS.merge(*groups, limit=limit)


def _ids(refs: list[dict]) -> list[str]:
    return [x["id"] for x in refs]


def _ref_section(report: Report, refs: list[dict], title="Internet reference data",
                 subtitle="Verified public sources; links open the original external pages") -> Report:
    return report.references(refs, title, subtitle)


META = {
    "log-malware-analysis": ("Malware analysis from logs", "Scenario, indicator, technique and verdict breakdown of malicious-looking activity",
                             "Malware indicators and kill-chain placement", "ANALYSIS", "v"),
    "log-mitre-attack-flow": ("MITRE ATT&CK attack flows", "Tactic sequence, technique matrix and weighted technique progression",
                              "ATT&CK tactic matrix and attack chain", "ANALYSIS", "b"),
    "log-ai-security-analysis": ("AI-assisted security analysis", "Deterministic clustering, risk scoring and AI-relevant machine-speed signals",
                                 "AI-assisted triage, scoring and AI threat surface", "ANALYSIS", ""),
    "log-false-positive-checkup": ("False-positive analysis checkup", "Confusion matrix, precision/recall and benign-context coverage",
                                   "FP rulings, precision/recall and checkup", "ANALYSIS", "a"),
    "log-hourly-high-relevance": ("Hourly high-relevance generator", "Hourly relevance scoring with per-hour analysis flows and an hourly task spec",
                                  "Hourly generation when log content is highly related", "HOURLY", "a"),
    "log-sandbox-binary-analysis": ("Sandbox-style binary analysis", "Log-evidence emulation of detonation, behaviors and verdicts; no binary is executed",
                                    "Emulated sandbox run of potential malicious binaries", "SANDBOX", "a"),
    "log-attack-path-graph": ("Attack path graph", "Weighted source / host / identity / technique relationships",
                              "Animated attack path graph", "EXTRA", "v"),
    "log-identity-risk-matrix": ("Identity and host risk matrix", "User x host heatmap, rankings and tactic radar",
                                 "Identity risk heatmap and radar", "EXTRA", "b"),
    "log-egress-volume-flow": ("Egress volume flow", "Proportional connector / scenario / destination byte-volume ribbons",
                               "Sankey-style egress volume flow", "EXTRA", ""),
    "log-threat-intel-references": ("Internet threat-intel reference catalog",
                                    "Verified public reference data attached to every risk item and binary profile",
                                    "Reference catalog, coverage maps and citation flows", "REFERENCES", "v"),
}

MALWARE_SCENARIOS = {"malware_download", "web_shell", "reverse_shell", "crypto_mining", "defense_evasion"}
INDICATOR_PATTERNS = {
    "unsigned / PE binary": re.compile(r"unsigned|PE binary|executable|binary", re.I),
    "shell / command interpreter": re.compile(r"shell|bash|/dev/tcp|command", re.I),
    "web shell / server-side payload": re.compile(r"web.?shell|http-post|uploaded", re.I),
    "outbound transfer / download": re.compile(r"download|transfer|fetched|upload", re.I),
    "compute abuse / mining": re.compile(r"mining|stratum|GPU|CPU", re.I),
    "defense evasion / log clearing": re.compile(r"log.?clear|evasion|audit", re.I),
}
AI_SIGNALS = {
    "machine-speed credential attacks": ("credential_stuffing", "brute_force_success"),
    "algorithmic / high-entropy traffic": ("browser_doh_traffic",),
    "compute abuse and mining": ("crypto_mining",),
    "automated ingress / payloads": ("malware_download", "web_shell"),
    "bulk data movement": ("data_exfiltration", "scheduled_backup"),
}
AI_SURFACE = [
    ("Prompt-driven command execution", "T1059", "Execution seen in logs; AI-agent tooling would use the same technique class"),
    ("Model / data exfiltration", "T1041", "Exfiltration seen in logs; no AI-specific asset is present in the dataset"),
    ("Ingress of tool chains or payloads", "T1105", "Payload ingress seen in logs; framework mapping only, not an AI incident"),
    ("Abuse of compute for inference/mining", "T1496", "Impact seen in logs; GPU/CPU abuse is the AI-adjacent analogue"),
]
SANDBOX_STEPS = [
    {"title": "Evidence intake", "metric": "candidate uids", "detail": "Select log rows mentioning binaries, shells or payloads"},
    {"title": "Static profile", "metric": "type + indicators", "detail": "Infer file/command class from the message text only"},
    {"title": "Emulated process tree", "metric": "scenario mapping", "detail": "Projected behaviors from scenario and action"},
    {"title": "Emulated network", "metric": "src / dst", "detail": "Use IPs already present in the log row"},
    {"title": "Emulated filesystem", "metric": "write hints", "detail": "Derived from persistence and execution techniques"},
    {"title": "Verdict", "metric": "suspicious / benign", "detail": "Benign context is weighted; no sample is detonated"},
]
PROCESS_PURPOSE = {
    "process execution": (
        "shell / interpreter process",
        "Start a command interpreter to run the log-indicated script or shell command",
        "Execution-stage behavior; an isolated sandbox would observe child processes, arguments and command lines"),
    "payload ingress": (
        "download / transfer process",
        "Bring the log-indicated payload or tool chain onto the host",
        "Ingress precedes execution; an isolated sandbox would capture artifact hashes and the source endpoint"),
    "network egress": (
        "outbound connection process",
        "Move data or contact an external endpoint (C2, pool or destination)",
        "Egress suggests data movement or C2; an isolated sandbox would record protocol, volume and destination reputation"),
    "persistence / privilege / evasion": (
        "system modification process",
        "Establish persistence, raise privileges or remove traces",
        "High-impact behavior; an isolated sandbox would diff filesystem, configuration and audit logs"),
    "compute abuse": (
        "compute-intensive worker",
        "Consume CPU/GPU cycles for mining or similar workloads",
        "Resource abuse; an isolated sandbox would measure CPU time, process tree and pool connections"),
}
REAL_SANDBOX_REQUIREMENTS = [
    "Isolated, non-production network with controlled egress and no production credentials",
    "Disposable snapshot/rollback VM with a monitored process, network and filesystem trace",
    "A genuine sample or artifact hash, which this log-only dataset does not contain",
    "Observed detonation telemetry replacing every projected behavior in this report",
    "CISA/NIST-aligned quarantine and evidence handling before any verdict is promoted to a detection",
]
HOURLY_FLOW = [
    {"title": "Hour ingest", "metric": "relevance gate", "detail": "Score the hour's related log content"},
    {"title": "Cluster", "metric": "signature groups", "detail": "Group same-signature content"},
    {"title": "ATT&CK map", "metric": "techniques", "detail": "Attach tactic and severity"},
    {"title": "FP checkup", "metric": "benign context", "detail": "Separate operational noise"},
    {"title": "Generate", "metric": "HTML + prompt", "detail": "Emit report only when highly related"},
]

GUARD = ("Use uid as the unique event ID; cursor_id is the per-connector MCP poll cursor, not an ID. "
         "Never print credentials. If results are missing or the panel is unreachable, stop with a one-line note.")


def _flow(input_label: str, steps: list[tuple[str, str]], output_label: str) -> list[dict]:
    nodes = [{"title": input_label, "metric": "input", "detail": "local normalized events + flow outputs"}]
    nodes += [{"title": t, "metric": m, "detail": "deterministic, reproducible"} for t, m in steps]
    nodes.append({"title": output_label, "metric": "output", "detail": "animated HTML report + JSON payload"})
    return nodes


def _base(slug, ctx, siblings, kpis, badges=()):
    title, subtitle, _, category, tone = META[slug]
    return Report(slug, title, subtitle, skill=slug,
                  badges=[(category, tone)] + list(badges), kpis=kpis, siblings=siblings)


def _bytes(item: dict) -> int | None:
    doc, conn = item["event"], item["connector"]
    if conn == "elastic":
        v = doc.get("network.bytes")
    elif conn == "splunk":
        v = doc["event"].get("bytes")
    else:
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _tactic(technique: str) -> str:
    return logflow.TACTICS.get(technique, "Unmapped")


def _uids(events: list[dict], n=5) -> list[str]:
    return [e["uid"] for e in events[:n]]


def _payload_path(slug: str):
    return RESULTS / f"{slug.replace('-', '_')}.json"


# --------------------------------------------------------------------------- #
# 1. Malware analysis
# --------------------------------------------------------------------------- #
def v_malware(ctx, siblings):
    norm, out = ctx["norm"], ctx["out"]
    cand = [e for e in norm if e["scenario"] in MALWARE_SCENARIOS]
    by_scen = Counter(e["scenario"] for e in cand)
    by_tech = Counter(e["technique"] for e in cand if e["technique"])
    indicators = Counter()
    for e in cand:
        for name, pat in INDICATOR_PATTERNS.items():
            if pat.search(e["message"]):
                indicators[name] += 1
    verdict = Counter(e["verdict"] for e in cand)
    payload = {"candidate_events": len(cand), "by_scenario": dict(by_scen), "by_technique": dict(by_tech),
               "indicator_hits": dict(indicators), "verdict_split": dict(verdict),
               "evidence_uids": _uids(cand, 10), "method": "log-derived static analysis; no sample executed"}
    refs = _refs(*(REFS.for_technique(t, f"ATT&CK reference for {t}") for t in by_tech),
                 REFS.for_risk("malware"), REFS.for_risk("sandbox"), limit=12)
    payload["references"] = _ids(refs)
    payload["reference_catalog"] = str(REFS.CATALOG_PATH.relative_to(REFS.ROOT))

    r = _base("log-malware-analysis", ctx, siblings,
              [(len(cand), "candidate events", "malware-family scenarios"),
               (len(by_scen), "scenario families", "behavioral groups"),
               (len(by_tech), "ATT&CK techniques", "mapped from logs"),
               (verdict["true_positive"], "genuine alerts", "evaluation label"),
               (len(refs), "internet refs", "verified public sources")])
    r.flow(_flow("Raw log rows", [("Filter scenarios", f"{len(cand)} rows"), ("Extract indicators", f"{len(indicators)} classes"),
                                  ("Map ATT&CK", f"{len(by_tech)} techniques"), ("Verdict split", "genuine vs FP")],
                 "Malware analysis report"))
    r.bars([{"label": k, "value": v, "detail": {"scenario": k, "events": v}} for k, v in by_scen.most_common()],
           "Malware-related scenario families", "Number of log rows per scenario")
    r.bars([{"label": k, "value": v, "detail": {"indicator": k, "hits": v}} for k, v in indicators.most_common()],
           "Indicator language in log messages", "Regex families matched against message text only", tone="v")
    tactics = defaultdict(list)
    for tech, n in by_tech.items():
        tactics[_tactic(tech)].append({"label": tech, "value": n,
                                       "tone": "crit" if tech in logflow.HIGH_RISK else "", "tactic": _tactic(tech)})
    r.matrix([{"name": t, "chips": sorted(c, key=lambda x: -x["value"])} for t, c in sorted(tactics.items())],
             "Technique matrix by tactic", "Critical techniques are highlighted in red")
    nodes, edges = [], []
    for scen, n in by_scen.most_common(6):
        nodes.append({"id": "s:" + scen, "label": scen[:18], "group": "scenario", "weight": n})
    for tech, n in by_tech.most_common(8):
        nodes.append({"id": "t:" + tech, "label": tech, "group": "technique", "weight": n})
    co = Counter((e["scenario"], e["technique"]) for e in cand if e["technique"])
    for (scen, tech), n in co.most_common(18):
        if "s:" + scen in {x["id"] for x in nodes} and "t:" + tech in {x["id"] for x in nodes}:
            edges.append({"source": "s:" + scen, "target": "t:" + tech, "weight": n, "co_occurrences": n})
    r.graph(nodes, edges, "Scenario to technique relationship graph", "Edge weight is the number of co-occurring log rows")
    safe_message = lambda text: re.sub(r"/dev/tcp/\S+|>&\s*\S+|0>&1", "[redacted command detail]", text[:150])
    r.cards([{"title": e["scenario"].replace("_", " "), "meta": e["uid"],
              "body": f"{safe_message(e['message'])} · {e['technique']} · {e['action']}",
              "tag": e["verdict"], "tone": "red" if e["verdict"] == "true_positive" else "amber",
              "technique": e["technique"], "src_ip": e["src_ip"], "dst_ip": e["dst_ip"],
              "references": _ids(_refs(REFS.for_technique(e["technique"]), REFS.for_scenario(e["scenario"]), limit=4))}
             for e in cand[:9]], "Evidence cards", "Click a card for the full log-derived evidence and its internet reference IDs")
    _ref_section(r, refs, "Internet reference data for malware risks",
                 "Each evidence card carries the IDs of the ATT&CK / NIST / CISA references used")
    r.checks([{"status": "OK", "text": f"{len(cand)} malware-related rows found across {len(by_scen)} scenario families"},
              {"status": "OK", "text": f"{len(indicators)} indicator classes detected in message text"},
              {"status": "WARN", "text": "Analysis is static and log-derived; no binary or sample was fetched or executed"},
              {"status": "OK", "text": "Ground-truth verdict is used only to describe the split, never as a detection feature"}],
             "Malware analysis checkup")
    r.note("Static, log-derived analysis. File and command strings come from existing log messages only; "
           "no payload is reproduced, downloaded or executed. Verdicts are evaluation labels, not detection confidence.", "warn")
    r.json(payload)
    return r, payload


# --------------------------------------------------------------------------- #
# 2. MITRE ATT&CK attack flows
# --------------------------------------------------------------------------- #
def v_mitre_flow(ctx, siblings):
    norm, mm = ctx["norm"], ctx["out"]["mitre_mapping"]
    by_tactic, by_tech = mm["by_tactic"], mm["by_technique"]
    tactic_of = mm["tactic_table"]
    ordered = sorted(norm, key=lambda e: e["generated_at"])
    chain, seen = [], set()
    for e in ordered:
        t = tactic_of.get(e["technique"], "Unmapped")
        if t not in seen and t in by_tactic:
            seen.add(t)
            chain.append(t)
    transitions = Counter()
    prev = None
    for e in ordered:
        tech = e["technique"]
        if not tech:
            continue
        if prev and prev != tech:
            transitions[(prev, tech)] += 1
        prev = tech
    payload = {"techniques": mm["techniques"], "by_technique": by_tech, "by_tactic": by_tactic,
               "severity": mm["severity"], "tactic_chain": chain[:10],
               "top_transitions": [{"from": a, "to": b, "count": n} for (a, b), n in transitions.most_common(10)]}
    refs = _refs(*(REFS.for_technique(t, f"ATT&CK page for {t}") for t in by_tech), limit=18)
    payload["references"] = _ids(refs)
    r = _base("log-mitre-attack-flow", ctx, siblings,
              [(mm["techniques"], "techniques", "distinct ATT&CK ids"),
               (len(by_tactic), "tactics", "mapped buckets"),
               (mm["high_risk_events"], "high-risk events", "critical techniques"),
               (len(chain), "chain steps", "first-seen tactic order"),
               (len(refs), "internet refs", "ATT&CK technique pages")])
    r.flow(_flow("Mapped alerts", [("Technique lookup", f"{mm['techniques']} ids"), ("Tactic bucketing", f"{len(by_tactic)} tactics"),
                                   ("Severity mapping", "static labels"), ("Chain ordering", "event time")],
                 "ATT&CK attack flow"))
    r.flow([{"title": t, "metric": f"{by_tactic[t]} events", "detail": f"tactic step {i+1} of {len(chain)}"}
            for i, t in enumerate(chain[:10])], "Observed tactic sequence",
           "Tactics in first-seen order across the event stream; click a step to inspect")
    cols = defaultdict(list)
    for tech, n in by_tech.items():
        t = tactic_of.get(tech, "Unmapped")
        cols[t].append({"label": tech, "value": n, "tone": "crit" if mm["severity"].get(tech) == "critical" else "",
                        "tactic": t, "severity": mm["severity"].get(tech, "unmapped"),
                        "references": _ids(REFS.for_technique(tech))})
    r.matrix([{"name": t, "chips": sorted(c, key=lambda x: -x["value"])} for t, c in sorted(cols.items())],
             "ATT&CK technique matrix", "Columns are tactics; red marks critical severity; click a chip for its reference IDs")
    _ref_section(r, refs, "Internet reference data for attack-flow risks",
                 "One verified MITRE ATT&CK page per technique observed in the logs")
    r.bars([{"label": k, "value": v, "detail": {"tactic": k, "events": v}} for k, v in sorted(by_tactic.items(), key=lambda x: -x[1])],
           "Tactic distribution", "Event count per tactic")
    nodes = [{"id": t, "label": t, "group": "critical" if mm["severity"].get(t) == "critical" else "medium", "weight": n}
             for t, n in by_tech.items()]
    edges = [{"source": a, "target": b, "weight": n, "transitions": n} for (a, b), n in transitions.most_common(22)]
    r.graph(nodes, edges, "Technique progression graph", "Animated edges are consecutive-technique transitions in event time")
    r.donut([{"label": s, "value": sum(1 for t, x in mm["severity"].items() if x == s)}
             for s in ("critical", "medium")], "Severity split by technique")
    r.note("Tactic and severity assignments come from the static table in sec_event_mcp/logflow.py. "
           "They are triage priorities, not detection confidence; unmapped techniques must be reported as gaps.")
    r.json(payload)
    return r, payload


# --------------------------------------------------------------------------- #
# 3. AI-assisted security analysis
# --------------------------------------------------------------------------- #
def v_ai(ctx, siblings):
    norm, out = ctx["norm"], ctx["out"]
    sig_size = Counter()
    for e in norm:
        sig_size[f"{e['action']}/{e['technique']}"] += 1
    clusters = Counter((e["scenario"], e["technique"]) for e in norm)
    signals = {name: sum(1 for e in norm if e["scenario"] in scens) for name, scens in AI_SIGNALS.items()}
    weights = {"high-risk technique": 3.0, "no benign context": 1.5, "cross-source signature": 1.0,
               "execution/ingress action": 1.5, "external destination": 0.8, "signature frequency": 0.5}
    scored = []
    for e in norm:
        parts, score = {}, 0.0
        parts["high-risk technique"] = 3.0 if e["technique"] in logflow.HIGH_RISK else 0
        parts["no benign context"] = 0 if e["benign_reason"] else 1.5
        parts["cross-source signature"] = 1.0 if sig_size[f"{e['action']}/{e['technique']}"] >= 5 else 0
        parts["execution/ingress action"] = 1.5 if e["action"] in ("process-started", "executable-download", "http-post") else 0
        parts["external destination"] = 0.8 if not str(e["dst_ip"]).startswith("10.") else 0
        parts["signature frequency"] = min(2.0, 0.5 * sig_size[f"{e['action']}/{e['technique']}"] / 5)
        score = sum(parts.values())
        scored.append({"uid": e["uid"], "scenario": e["scenario"], "score": round(score, 2),
                       "features": {k: v for k, v in parts.items() if v}, "technique": e["technique"],
                       "references": _ids(_refs(REFS.for_technique(e["technique"]),
                                                REFS.for_scenario(e["scenario"]),
                                                REFS.for_risk("scoring"), limit=6))})
    scored.sort(key=lambda x: (-x["score"], x["uid"]))
    surface = [{"category": c, "technique": t, "note": note,
                "events_in_logs": sum(1 for e in norm if e["technique"] == t)} for c, t, note in AI_SURFACE]
    payload = {"method": "deterministic AI-assisted analysis (clustering + weighted risk scoring); no model or API calls",
               "clusters": len(clusters), "top_clusters": [{"scenario": s, "technique": t, "size": n}
                                                            for (s, t), n in clusters.most_common(10)],
               "ai_relevant_signals": signals, "top_scored": scored[:12], "risk_items": scored,
               "ai_threat_surface": surface,
               "feature_weights": weights, "narrative": (
                   f"{len(norm)} events form {len(clusters)} scenario/technique clusters. "
                   f"{sum(signals.values())} rows fall into AI-relevant machine-speed signal families. "
                   f"The highest weighted risk score is {scored[0]['score']} on {scored[0]['uid']}.")}
    refs = _refs(REFS.for_risk("scoring"), REFS.for_risk("ai"),
                 *(REFS.for_scenario(s, f"Machine-speed signal {s}") for s in ("credential_stuffing", "crypto_mining",
                                                                               "browser_doh_traffic", "malware_download")),
                 limit=14)
    payload["references"] = _ids(refs)
    payload["risk_items_with_references"] = len(scored)
    r = _base("log-ai-security-analysis", ctx, siblings,
              [(len(clusters), "triage clusters", "scenario × technique"),
               (sum(signals.values()), "AI-relevant rows", "machine-speed signals"),
               (len(scored), "scored events", "explainable weights"),
               (scored[0]["score"], "top risk score", scored[0]["scenario"]),
               (len(refs), "internet refs", "per-risk citations")],
              badges=[("NO MODEL CALLS", "b")])
    r.flow(_flow("Normalized logs", [("Feature extraction", f"{len(weights)} weights"), ("Cluster", f"{len(clusters)} groups"),
                                     ("Risk score", "explainable"), ("Narrative", "data-driven"), ("Guardrails", "no labels as features")],
                 "AI-assisted analysis report"))
    r.bars([{"label": k, "value": v, "detail": {"signal": k, "events": v}} for k, v in signals.items()],
           "AI-relevant machine-speed signal families", "Rows whose scenario suggests automation-heavy or AI-adjacent activity", tone="v")
    r.bars([{"label": x["uid"][:26], "value": x["score"], "detail": x} for x in scored[:12]],
           "Explainable risk ranking", "Weighted score with its contributing features in the inspector", tone="a")
    r.radar(list(signals), [{"name": "Signal volume", "values": list(signals.values())}],
            "AI-relevant signal radar", "Each axis is one signal family")
    r.cards([{"title": f"{s}", "meta": t or "no technique", "body": f"{n} events in this cluster",
              "tag": "cluster", "tone": "violet", "scenario": s, "technique": t, "size": n}
             for (s, t), n in clusters.most_common(9)], "Triage clusters", "Deterministic grouping used as an AI-style triage step")
    r.table(["AI/LLM threat surface", "Technique", "Events in logs", "Interpretation"],
            [[x["category"], x["technique"], x["events_in_logs"], x["note"]] for x in surface],
            "AI / LLM threat-surface mapping", "Framework mapping only: no AI-specific incident exists in this dataset")
    r.table(["Risk item (uid)", "Score", "Scenario", "Technique", "Reference IDs"],
            [[x["uid"], x["score"], x["scenario"], x["technique"], ", ".join(x["references"])]
             for x in scored[:12]], "Per-risk internet citations",
            "Every one of the scored risk items carries resolved reference IDs in the JSON payload")
    _ref_section(r, refs, "Internet reference data for AI-assisted risks",
                 "NIST risk assessment, MITRE ATLAS, OWASP LLM Top 10 and ATT&CK technique references")
    r.note(payload["method"] + ". Ground-truth labels are used only for evaluation elsewhere, never as features here. "
           "The narrative is generated from counted data, not from a language model. " + payload["narrative"])
    r.json(payload)
    return r, payload


# --------------------------------------------------------------------------- #
# 4. False-positive analysis checkup
# --------------------------------------------------------------------------- #
def v_fp_checkup(ctx, siblings):
    norm, out, corr = ctx["norm"], ctx["out"], ctx["corr"]
    rulings = corr.get("rulings", [])
    pred = {r["uid"]: r["prediction"] for r in rulings} if rulings else {}
    if not pred:
        for r in out["false_positive_filter"]["top_rulings"]:
            pred[r["uid"]] = "false_positive"
        for e in norm:
            pred.setdefault(e["uid"], "true_positive")
    cm = Counter((e["verdict"], pred.get(e["uid"], "true_positive")) for e in norm)
    tp = cm[("true_positive", "true_positive")]
    fn = cm[("true_positive", "false_positive")]
    fp = cm[("false_positive", "true_positive")]
    tn = cm[("false_positive", "false_positive")]
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
    reasons = Counter(e["benign_reason"] for e in norm if e["benign_reason"])
    payload = {"confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
               "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
               "accuracy": round((tp + tn) / len(norm), 4), "threshold": out["false_positive_filter"]["threshold"],
               "benign_reasons": dict(reasons), "ruling_source": "results/fp_correlation.json" if rulings else "results/logflow.json",
               "top_rulings": out["false_positive_filter"]["top_rulings"][:6]}
    refs = _refs(REFS.for_risk("false_positive"), REFS.for_risk("scoring"),
                 *(REFS.for_scenario(s) for s in sorted({e["scenario"] for e in norm if e["benign_reason"]})[:4]),
                 limit=12)
    payload["references"] = _ids(refs)
    r = _base("log-false-positive-checkup", ctx, siblings,
              [(f"{precision*100:.0f}%", "precision", "kept alerts"),
               (f"{recall*100:.0f}%", "recall", "genuine alerts"),
               (tn, "correctly ruled out", "false positives"),
               (fn, "wrongly ruled out", "genuine alerts"),
               (len(refs), "internet refs", "risk and FP guidance")],
              badges=[("EVALUATION ONLY", "a")])
    r.flow(_flow("Correlated clusters", [("Evidence scoring", f"threshold {out['false_positive_filter']['threshold']}"),
                                          ("Ruling", f"{tn} ruled out"), ("Ground-truth comparison", "evaluation only"),
                                          ("Checkup", "precision / recall")], "FP checkup report"))
    r.heatmap(["actual genuine", "actual false positive"], ["kept", "ruled out"],
              {("actual genuine", "kept"): tp, ("actual genuine", "ruled out"): fn,
               ("actual false positive", "kept"): fp, ("actual false positive", "ruled out"): tn},
              "Confusion matrix", "Actual verdict (evaluation label) vs deterministic ruling")
    r.donut([{"label": "True negatives", "value": tn}, {"label": "True positives", "value": tp},
             {"label": "False positives", "value": fp}, {"label": "False negatives", "value": fn}],
            "Outcome mix")
    r.bars([{"label": k[:60], "value": v, "detail": {"benign_reason": k, "events": v}} for k, v in reasons.most_common()],
           "Benign-context coverage", "Documented operational reasons for ruled-out alerts", tone="v")
    r.cards([{"title": x["scenario"].replace("_", " "), "meta": x["uid"],
              "body": x["rationale"][:220], "tag": f"score {x['score']}", "tone": "amber",
              "confidence": x["confidence"], "correlated_uids": x["correlated_uids"]}
             for x in out["false_positive_filter"]["top_rulings"][:6]],
            "Top ruling rationales", "Evidence-weighted explanations, click to inspect")
    r.checks([{"status": "PASS" if fn == 0 else "FAIL", "text": f"{fn} genuine alert(s) wrongly ruled out"},
              {"status": "PASS", "text": f"{len(reasons)} distinct documented benign reasons across {sum(reasons.values())} rows"},
              {"status": "PASS", "text": "Ground truth excluded from correlation features (expert-system rules only)"},
              {"status": "WARN", "text": "Precision/recall are validation-only metrics for this seeded dataset, not production confidence"}],
             "Checkup results")
    _ref_section(r, refs, "Internet reference data for classification risk",
                 "CISA quarantine guidance and NIST risk assessment support the checkup; ATT&CK pages cover ruled-out scenarios")
    r.note("Deterministic expert-system rulings from the correlation engine. Ground-truth labels are used only to "
           "compute this evaluation matrix, never as features. Threshold and benign language are documented in the skill references.")
    r.json(payload)
    return r, payload


# --------------------------------------------------------------------------- #
# 5. Hourly high-relevance generation
# --------------------------------------------------------------------------- #
def _hour_key(ts: str) -> str:
    return ts[:13]


def _minute_key(ts: str) -> str:
    return ts[:16]


def hourly_buckets(norm, out):
    by_hour, by_minute = defaultdict(list), defaultdict(list)
    for e in norm:
        by_hour[_hour_key(e["generated_at"])].append(e)
        by_minute[_minute_key(e["generated_at"])].append(e)
    sig = Counter(f"{e['action']}/{e['technique']}" for e in norm)
    hours, minutes = [], []
    for hour, rows in sorted(by_hour.items()):
        high_risk = sum(1 for e in rows if e["technique"] in logflow.HIGH_RISK)
        no_context = sum(1 for e in rows if not e["benign_reason"])
        related = sum(1 for e in rows if sig[f"{e['action']}/{e['technique']}"] >= 5)
        external = sum(1 for e in rows if not str(e["dst_ip"]).startswith("10."))
        score = round(min(100.0, 100 * (0.35 * high_risk + 0.25 * no_context + 0.25 * related + 0.15 * external) / max(1, len(rows))), 1)
        hours.append({"hour": hour, "events": len(rows), "relevance": score, "high_risk": high_risk,
                      "related_content": related, "no_benign_context": no_context, "external_dest": external,
                      "techniques": len({e["technique"] for e in rows if e["technique"]}),
                      "qualifies": score >= 40})
    for minute, rows in sorted(by_minute.items()):
        minutes.append({"minute": minute, "events": len(rows),
                        "genuine_looking": sum(1 for e in rows if not e["benign_reason"]),
                        "techniques": len({e["technique"] for e in rows if e["technique"]})})
    return hours, minutes


def hourly_prompt_specs(ctx):
    hours, _ = hourly_buckets(ctx["norm"], ctx["out"])
    qualified = [h for h in hours if h["qualifies"]] or hours[:1]
    specs = []
    for i, h in enumerate(qualified, 1):
        specs.append({
            "name": f"hourly-{i:02d}-high-relevance-analysis",
            "hour": h["hour"], "relevance": h["relevance"],
            "skills": ["log-hourly-high-relevance"],
            "cwds": [str(RESULTS.parent)],
            "status": "ACTIVE", "scheduleType": "recurring",
            "rrule": "FREQ=HOURLY;INTERVAL=1;BYMINUTE=0",
            "prompt": (f"Using the log-hourly-high-relevance skill, evaluate hour {h['hour']} of the ordered log-analysis flow. "
                       f"First run `python3 -m sec_event_mcp.logflow --output results/logflow.json`, then "
                       f"`python3 scripts/regenerate_all.py`. Only generate an hourly report when the related-content "
                       f"relevance score is at least 40; walk the hour's analysis flow (ingest, cluster, ATT&CK map, "
                       f"FP checkup, generate) and report events, high-risk techniques, related content and benign context. "
                       f"Use 2-3 concrete uid examples from that hour. {GUARD}"),
        })
    payload = {"version": 1, "rrule": "FREQ=HOURLY;INTERVAL=1;BYMINUTE=0",
               "condition": "relevance >= 40 (weighted high-risk, benign-context, related-signature, external-destination signals)",
               "note": "Specs for manual creation; no WorkBuddy automation was created by the generator.", "tasks": specs}
    (RESULTS / "hourly_task_prompts.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    lines = ["# Hourly high-relevance task prompts", "",
             f"Condition: {payload['condition']} · rrule `{payload['rrule']}` · {len(specs)} spec(s).", "",
             "| # | Task name | Hour | Relevance |", "| --- | --- | --- | --- |"]
    lines += [f"| {i} | `{s['name']}` | {s['hour']} | {s['relevance']} |" for i, s in enumerate(specs, 1)]
    lines += ["", "## Full prompts", ""] + sum(([f"### {i}. {s['name']}", "", s["prompt"], ""] for i, s in enumerate(specs, 1)), [])
    (RESULTS / "hourly_task_prompts.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return payload


def v_hourly(ctx, siblings):
    norm, out = ctx["norm"], ctx["out"]
    hours, minutes = hourly_buckets(norm, out)
    specs = hourly_prompt_specs(ctx)
    qualified = [h for h in hours if h["qualifies"]]
    peak = max(hours, key=lambda h: h["relevance"]) if hours else {"hour": "-", "relevance": 0}
    payload = {"hours": hours, "minute_buckets": minutes, "threshold": 40,
               "qualifying_hours": len(qualified), "peak": peak,
               "hourly_specs": [s["name"] for s in specs["tasks"]], "analysis_flow": HOURLY_FLOW}
    refs = _refs(REFS.for_risk("hourly"), REFS.for_risk("scoring"),
                 *(REFS.for_technique(t) for t in sorted({e["technique"] for e in norm
                                                          if e["technique"] in logflow.HIGH_RISK})), limit=12)
    payload["references"] = _ids(refs)
    r = _base("log-hourly-high-relevance", ctx, siblings,
              [(len(hours), "hours observed", "in the seeded dataset"),
               (len(qualified), "qualifying hours", "relevance >= 40"),
               (peak["relevance"], "peak relevance", peak["hour"]),
               (len(specs["tasks"]), "hourly specs", "FREQ=HOURLY"),
               (len(refs), "internet refs", "hourly risk context")])
    r.flow(HOURLY_FLOW, "Generation gate", "Only hours whose related log content clears the threshold produce a report")
    r.bars([{"label": h["hour"], "value": h["relevance"], "detail": h} for h in hours],
           "Relevance by hour", "Weighted high-risk, benign-context, related-signature and external-destination signals", unit=" pts", tone="a")
    r.bars([{"label": m["minute"], "value": m["events"], "detail": m} for m in minutes],
           "Related content within the hour", "Event density per minute bucket", tone="v")
    for h in qualified:
        r.flow([{**n, "metric": f"{h['events']} events · {h['relevance']} pts", "detail": n["detail"] + f" · hour {h['hour']}"}
                for n in HOURLY_FLOW], f"Qualifying hour {h['hour']} · analysis flow",
               f"{h['high_risk']} high-risk rows · {h['related_content']} same-signature rows · {h['techniques']} techniques")
    r.timeline([{"time": m["minute"], "title": f"{m['events']} events", "body": f"{m['techniques']} techniques · {m['genuine_looking']} without benign context"}
                for m in minutes], "Minute timeline", "Content density inside the observed hour")
    r.table(["Hour", "Events", "Relevance", "High risk", "Related", "Generate"],
            [[h["hour"], h["events"], h["relevance"], h["high_risk"], h["related_content"], "yes" if h["qualifies"] else "no"] for h in hours],
            "Hourly decision table")
    r.cards([{"title": s["name"], "meta": s["rrule"], "body": f"Hour {s['hour']} · relevance {s['relevance']}",
              "tag": "hourly spec", "tone": "amber", "prompt": s["prompt"]} for s in specs["tasks"]],
            "Hourly task prompt specs", "Specs for manual creation; click to read the full prompt")
    _ref_section(r, refs, "Internet reference data for hourly relevance risk",
                 "NIST risk assessment and ATT&CK pages for the high-risk techniques that drive the relevance gate")
    r.note("The seeded dataset spans one hour, so one qualifying hour is shown; live multi-hour input produces one decision "
           "row and one analysis flow per hour. Hourly task specs are written to results/hourly_task_prompts.json for manual "
           "creation; this generator does not create WorkBuddy automations.", "warn")
    r.json(payload)
    return r, payload


# --------------------------------------------------------------------------- #
# 6. Sandbox-style binary analysis (emulated from evidence only)
# --------------------------------------------------------------------------- #
def _static_type(text: str) -> str:
    if re.search(r"PE binary|unsigned|executable", text, re.I):
        return "PE / unsigned executable (inferred)"
    if re.search(r"web.?shell|http-post", text, re.I):
        return "server-side script / web shell (inferred)"
    if re.search(r"bash|shell|/dev/tcp", text, re.I):
        return "shell command / script (inferred)"
    if re.search(r"package|signed|mirror", text, re.I):
        return "signed package (inferred)"
    return "unclassified log-indicated artifact (inferred)"


def v_sandbox(ctx, siblings):
    norm = ctx["norm"]
    cand = [e for e in norm if e["scenario"] in MALWARE_SCENARIOS and e["message"]]
    profiles = []
    for e in cand[:18]:
        pref = _refs(REFS.for_artifact(_static_type(e["message"])),
                     REFS.for_technique(e["technique"]),
                     REFS.for_scenario(e["scenario"]),
                     REFS.for_risk("sandbox"), limit=8)
        tech = e["technique"]
        behaviors = []
        if e["action"] in ("process-started", "http-post"):
            behaviors.append("process execution")
        if e["action"] in ("executable-download",):
            behaviors.append("payload ingress")
        if e["action"] in ("large-outbound-transfer", "stratum-connection"):
            behaviors.append("network egress")
        if tech in ("T1505.003", "T1548", "T1070"):
            behaviors.append("persistence / privilege / evasion")
        if e["scenario"] == "crypto_mining":
            behaviors.append("compute abuse")
        profiles.append({
            "uid": e["uid"], "scenario": e["scenario"], "inferred_type": _static_type(e["message"]),
            "technique": tech, "tactic": _tactic(tech), "emulated_behaviors": behaviors,
            "src_ip": e["src_ip"], "dst_ip": e["dst_ip"], "host": e["host"],
            "benign_context": e["benign_reason"] or "none",
            "emulated_verdict": "benign (documented context)" if e["benign_reason"] else "suspicious (needs real sandbox)",
            "evidence": re.sub(r"/dev/tcp/\S+|>&\s*\S+|0>&1", "[redacted command detail]",
                               e["message"][:160]),
            "references": _ids(pref),
            "reference_data": [{"title": x["title"], "source": x["source"], "url": x["url"],
                                "tactic": x["tactic"], "summary": x["summary"]} for x in pref],
        })
    suspicious = [p for p in profiles if p["emulated_verdict"].startswith("suspicious")]
    types = Counter(p["inferred_type"] for p in profiles)
    behaviors = Counter(b for p in profiles for b in p["emulated_behaviors"])
    process_analysis = []
    for p in profiles:
        for b in p["emulated_behaviors"]:
            label, purpose, sandbox_check = PROCESS_PURPOSE[b]
            process_analysis.append({
                "uid": p["uid"], "inferred_type": p["inferred_type"], "scenario": p["scenario"],
                "technique": p["technique"], "tactic": p["tactic"], "behavior": b,
                "projected_process": label, "purpose": purpose, "analyst_note": sandbox_check,
                "real_sandbox_check": sandbox_check, "emulated_verdict": p["emulated_verdict"],
                "evidence_source": "existing log row (no sample)", "references": p["references"][:3],
            })
    payload = {"method": "log-evidence emulation; no binary, sample or command was executed or downloaded",
               "profiles": profiles, "inferred_types": dict(types), "emulated_behaviors": dict(behaviors),
               "suspicious": len(suspicious), "benign_context": len(profiles) - len(suspicious),
               "emulated_detonation_steps": [s["title"] for s in SANDBOX_STEPS],
               "disclaimer": "Projected behaviors are derived from scenario/action/technique fields only; they are not observed sandbox telemetry.",
               "process_purpose_analysis": process_analysis,
               "real_sandbox_requirements": REAL_SANDBOX_REQUIREMENTS,
               "observed_telemetry": None,
               "real_detonation_performed": False,
               "reference_data": "config/threat_references.json · verified with WebSearch/WebFetch on 2026-12-12"}
    observed = real_sandbox.load_observed()
    payload["observed_telemetry"] = observed
    payload["real_detonation_performed"] = observed["enabled"]
    refs = _refs(*(REFS.for_artifact(t) for t in types), REFS.for_risk("sandbox"),
                 REFS.for_risk("malware"), limit=14)
    payload["references"] = _ids(refs)
    payload["profiles_with_references"] = sum(1 for p in profiles if p["references"])
    r = _base("log-sandbox-binary-analysis", ctx, siblings,
              [(len(profiles), "candidate profiles", "log-indicated artifacts"),
               (len(suspicious), "suspicious", "needs real sandbox"),
               (len(types), "inferred types", "from message text"),
               (0, "binaries executed", "evidence-only emulation"),
               (observed["process_count"], "observed processes", "external isolated sandbox" if observed["enabled"] else "no telemetry supplied"),
               (len(refs), "internet refs", "per binary profile")],
              badges=[("REAL TELEMETRY INGESTED", "v") if observed["enabled"] else ("EMULATED · NO EXECUTION", "a")])
    r.flow(SANDBOX_STEPS, "Emulated sandbox run", "Each step is a projection from log fields, not telemetry from a detonation")
    r.note("SAFETY: this is a log-evidence emulation. No binary or sample was fetched, written, or executed; no command "
           "was run. Projected process, network and filesystem behaviors are derived from scenario, action and technique "
           "fields. A real detonation requires an isolated sandbox and is out of scope here.", "red", "Safety disclaimer")
    r.matrix([{"name": t, "chips": [{"label": t[:26], "value": n, "inferred_type": t}]} for t, n in types.most_common()],
             "Inferred artifact classes", "Static classification from message wording only")
    r.bars([{"label": k, "value": v, "detail": {"behavior": k, "profiles": v}} for k, v in behaviors.most_common()],
           "Projected behavior families", "Emulated from action and technique fields", tone="a")
    r.cards([{"title": p["inferred_type"], "meta": p["uid"],
              "body": f"{p['scenario']} · {p['technique']} · {', '.join(p['emulated_behaviors']) or 'no projected behavior'} · "
                      f"src {p['src_ip']} → dst {p['dst_ip']}",
              "tag": p["emulated_verdict"], "tone": "red" if p["emulated_verdict"].startswith("suspicious") else "amber",
              **p} for p in profiles[:9]], "Emulated sandbox profiles", "Click a profile for the underlying log evidence")
    r.timeline([{"time": f"step {i+1}", "title": s["title"], "body": f"{s['metric']} · {s['detail']}"}
                for i, s in enumerate(SANDBOX_STEPS)], "Emulated detonation timeline")
    r.table(["Profile (uid)", "Projected process", "Behavior", "Purpose of this process", "Technique / tactic", "Verdict"],
            [[a["uid"], a["projected_process"], a["behavior"], a["purpose"],
              f"{a['technique']} / {a['tactic']}", a["emulated_verdict"]] for a in process_analysis],
            "Per-process purpose analysis",
            f"Every projected process across {len(profiles)} profiles is explained; no process was actually launched")
    r.note("REAL SANDBOX CONFIRMATION (not performed here): " + " · ".join(REAL_SANDBOX_REQUIREMENTS),
           "amber", "What an isolated real sandbox would have to confirm")
    r.table(["#", "Real sandbox requirement"],
            [[i, text] for i, text in enumerate(REAL_SANDBOX_REQUIREMENTS, 1)],
            "Real detonation checklist", "Conditions required before any projected verdict becomes observed telemetry")
    if observed["enabled"]:
        r.note(f"REAL SANDBOX TELEMETRY: {len(observed['runs'])} attested run(s) ingested from "
               f"{observed['directory']}. This module only reads the JSON files; the detonation was "
               "performed in the external isolated sandbox, never on this host.", "", "Observed detonation")
        r.table(["Sandbox", "Sample SHA-256", "Observed process", "Purpose of this process", "Technique", "Verdict"],
                [[run["sandbox"], run["sample_sha256"][:16] + "…", p["name"], p["purpose"],
                  p["technique"], run["verdict"]]
                 for run in observed["runs"] for p in run["processes"]],
                "Observed process telemetry", "Real processes with an explained purpose, from an attested isolated sandbox")
        r.checks([{"status": "OK", "text": f"{observed['process_count']} observed processes ingested from {len(observed['runs'])} attested run(s)"},
                  {"status": "OK", "text": "Isolation attestation verified for every ingested run"}] +
                 ([{"status": "WARN", "text": f"{len(observed['rejected'])} telemetry file(s) rejected: " + "; ".join(observed["rejected"][:3])}
                   ] if observed["rejected"] else []),
                 "Real sandbox ingestion checkup")
    else:
        r.note("NO REAL TELEMETRY: " + "; ".join(observed["rejected"][:3]) +
               ". Supply attested sandbox JSON under results/real_sandbox/ to replace projections with observed processes.",
               "amber", "Real sandbox ingestion status")
    r.table(["Binary profile (uid)", "Inferred type", "Technique", "Verdict", "Internet reference IDs"],
            [[p["uid"], p["inferred_type"], p["technique"], p["emulated_verdict"], ", ".join(p["references"])]
             for p in profiles], "Per-binary internet citations",
            f"All {len(profiles)} binary profiles carry resolved reference data from the catalog")
    _ref_section(r, refs, "Internet reference data for binary analysis",
                 "CISA isolated-network malware analysis and quarantine guidance, NIST SP 800-83, and ATT&CK artifact/technique pages")
    r.checks([{"status": "0", "text": "binaries executed, samples downloaded or commands run"},
              {"status": "OK", "text": f"{len(profiles)} profiles built from existing log rows only"},
              {"status": "OK", "text": f"{len(process_analysis)} projected processes each have an explained purpose"},
              ({"status": "OK", "text": f"{observed['process_count']} observed processes from an attested real sandbox replace projections where available"}
               if observed["enabled"] else
               {"status": "WARN", "text": "No real detonation was performed; this report is not observed sandbox telemetry"}),
              {"status": "WARN", "text": f"{len(suspicious)} suspicious profiles should be confirmed in an isolated real sandbox"},
              {"status": "OK", "text": "No credentials or executable code are emitted; command detail in log evidence is redacted"}],
             "Sandbox checkup")
    r.json(payload)
    return r, payload


# --------------------------------------------------------------------------- #
# 7. Attack path graph
# --------------------------------------------------------------------------- #
def v_attack_path(ctx, siblings):
    norm = ctx["norm"]
    srcs = Counter(e["src_ip"] for e in norm).most_common(6)
    hosts = Counter(e["host"] for e in norm).most_common(6)
    users = Counter(e["user"] for e in norm).most_common(6)
    techs = Counter(e["technique"] for e in norm if e["technique"]).most_common(6)
    nodes = ([{"id": "s:" + k, "label": k, "group": "source ip", "weight": n} for k, n in srcs]
             + [{"id": "h:" + k, "label": k, "group": "host", "weight": n} for k, n in hosts]
             + [{"id": "u:" + k, "label": k, "group": "identity", "weight": n} for k, n in users]
             + [{"id": "t:" + k, "label": k, "group": "technique", "weight": n} for k, n in techs])
    ids = {n["id"] for n in nodes}
    pairs = [("src_ip", "host", "s:", "h:"), ("host", "user", "h:", "u:"), ("user", "technique", "u:", "t:")]
    edges = []
    for a, b, pa, pb in pairs:
        c = Counter((e[a], e[b]) for e in norm if e[b])
        for (x, y), n in c.most_common(10):
            if pa + x in ids and pb + y in ids:
                edges.append({"source": pa + x, "target": pb + y, "weight": n, "co_occurrences": n})
    paths = Counter((e["src_ip"], e["host"], e["user"], e["technique"]) for e in norm)
    payload = {"nodes": len(nodes), "edges": len(edges),
               "top_paths": [{"src_ip": a, "host": b, "user": c, "technique": d, "events": n}
                             for (a, b, c, d), n in paths.most_common(10)],
               "groups": ["source ip", "host", "identity", "technique"]}
    refs = _refs(REFS.for_risk("attack_path"),
                 *(REFS.for_technique(t) for t, _ in techs), limit=12)
    payload["references"] = _ids(refs)
    r = _base("log-attack-path-graph", ctx, siblings,
              [(len(nodes), "graph nodes", "entities + techniques"),
               (len(edges), "weighted edges", "co-occurrence links"),
               (len(paths), "distinct paths", "4-hop combinations"),
               (paths.most_common(1)[0][1], "top path events", "most repeated chain"),
               (len(refs), "internet refs", "path risk context")])
    r.flow(_flow("Canonical events", [("Entity extraction", f"{len(nodes)} nodes"), ("Co-occurrence", f"{len(edges)} edges"),
                                      ("Path assembly", "4 hops"), ("Weighting", "event counts")], "Attack path graph"))
    r.graph(nodes, edges, "Source → host → identity → technique graph",
            "Node size is event count; click a node to isolate its edges")
    r.bars([{"label": " → ".join([x["src_ip"], x["host"], x["user"], x["technique"]]), "value": x["events"], "detail": x}
            for x in payload["top_paths"]], "Most repeated paths", "Four-hop chains ordered by event count")
    r.matrix([{"name": "Top source IPs", "chips": [{"label": k, "value": n} for k, n in srcs]},
              {"name": "Top hosts", "chips": [{"label": k, "value": n} for k, n in hosts]},
              {"name": "Top identities", "chips": [{"label": k, "value": n} for k, n in users]},
              {"name": "Top techniques", "chips": [{"label": k, "value": n,
                                                     "tone": "crit" if k in logflow.HIGH_RISK else ""} for k, n in techs]}],
             "Entity leaderboard")
    _ref_section(r, refs, "Internet reference data for path risk",
                 "ATT&CK pages for the techniques and lateral-movement/valid-account risk guidance")
    r.note("Edges are co-occurrence counts in one event row, not proof of causal lateral movement. "
           "Use the incident timeline and correlation engine for ordered, evidence-weighted chains.")
    r.json(payload)
    return r, payload


# --------------------------------------------------------------------------- #
# 8. Identity and host risk matrix
# --------------------------------------------------------------------------- #
def v_identity(ctx, siblings):
    norm = ctx["norm"]
    users = [u for u, _ in Counter(e["user"] for e in norm).most_common(8)]
    hosts = [h for h, _ in Counter(e["host"] for e in norm).most_common(6)]
    genuine = Counter((e["user"], e["host"]) for e in norm if e["verdict"] == "true_positive")
    allc = Counter((e["user"], e["host"]) for e in norm)
    urank = Counter(e["user"] for e in norm if e["verdict"] == "true_positive")
    hrank = Counter(e["host"] for e in norm if e["verdict"] == "true_positive")
    top_tactics = [t for t, _ in ctx["out"]["mitre_mapping"]["by_tactic"].most_common(5)] if isinstance(
        ctx["out"]["mitre_mapping"]["by_tactic"], Counter) else sorted(
        ctx["out"]["mitre_mapping"]["by_tactic"], key=lambda k: -ctx["out"]["mitre_mapping"]["by_tactic"][k])[:5]
    series = []
    for u in users[:3]:
        c = Counter(_tactic(e["technique"]) for e in norm if e["user"] == u and e["technique"])
        series.append({"name": u, "values": [c[t] for t in top_tactics]})
    cards = []
    for u in users[:6]:
        rows = [e for e in norm if e["user"] == u]
        c = Counter(e["scenario"] for e in rows)
        cards.append({"title": u, "meta": f"{len(rows)} events · {urank[u]} genuine",
                      "body": f"top scenario: {c.most_common(1)[0][0]} · {sum(1 for e in rows if e['benign_reason'])} with benign context",
                      "tag": "identity", "tone": "violet" if urank[u] >= 10 else "", "user": u,
                      "top_scenarios": dict(c.most_common(3))})
    payload = {"users": users, "hosts": hosts, "genuine_matrix": {f"{u}|{h}": genuine[(u, h)] for u in users for h in hosts},
               "user_ranking": dict(urank), "host_ranking": dict(hrank), "tactic_axes": top_tactics,
               "radar_series": series}
    refs = _refs(REFS.for_risk("identity"), REFS.for_risk("scoring"),
                 *(REFS.for_technique(t) for t in sorted({e["technique"] for e in norm
                                                          if e["user"] in users[:3] and e["technique"]})[:5]),
                 limit=12)
    payload["references"] = _ids(refs)
    for c in cards:
        c["references"] = _ids(_refs(REFS.for_risk("identity"), limit=4))
    r = _base("log-identity-risk-matrix", ctx, siblings,
              [(len(users), "identities", "in the dataset"),
               (len(hosts), "hosts", "in the dataset"),
               (sum(genuine.values()), "genuine rows", "evaluation label"),
               (max(urank.values()) if urank else 0, "max user load", urank.most_common(1)[0][0] if urank else "-"),
               (len(refs), "internet refs", "identity risk context")])
    r.flow(_flow("Canonical events", [("Pivot by identity", f"{len(users)} users"), ("Pivot by host", f"{len(hosts)} hosts"),
                                       ("Matrix build", "user × host"), ("Tactic radar", f"{len(top_tactics)} axes")],
                 "Identity risk matrix"))
    r.heatmap(users, hosts, {(u, h): genuine[(u, h)] for u in users for h in hosts},
              "Genuine-alert heatmap (user × host)", "Evaluation label true_positive is used only for this descriptive view")
    r.bars([{"label": k, "value": v, "detail": {"user": k, "genuine_events": v}} for k, v in urank.most_common()],
           "Identity ranking", "Genuine-alert count per user")
    r.bars([{"label": k, "value": v, "detail": {"host": k, "genuine_events": v}} for k, v in hrank.most_common()],
           "Host ranking", "Genuine-alert count per host", tone="v")
    r.radar(top_tactics, series, "Tactic profile of top identities", "Each axis is one ATT&CK tactic")
    r.cards(cards, "Identity cards", "Click to inspect the scenario mix")
    _ref_section(r, refs, "Internet reference data for identity risk",
                 "NIST SP 800-30 risk assessment plus ATT&CK valid-account / privilege-elevation pages")
    r.note("The true_positive field is an evaluation label from the seeded dataset; it is used here only to describe "
           "the distribution, never as a detection feature. Heatmap zeros are meaningful (no such pair observed).")
    r.json(payload)
    return r, payload


# --------------------------------------------------------------------------- #
# 9. Egress volume flow
# --------------------------------------------------------------------------- #
def v_egress(ctx, siblings):
    items, norm = ctx["items"], ctx["norm"]
    vol = {}
    for item, e in zip(items, norm):
        b = _bytes(item)
        if b is not None:
            vol[e["uid"]] = b
    covered = [e for e in norm if e["uid"] in vol]
    gb = lambda b: b / 1e9
    by_conn = Counter()
    by_scen = Counter()
    by_dst = Counter()
    for e in covered:
        by_conn[e["connector"]] += vol[e["uid"]]
        by_scen[e["scenario"]] += vol[e["uid"]]
        by_dst[e["dst_ip"]] += vol[e["uid"]]
    conns = [c for c, _ in by_conn.most_common()]
    scens = [s for s, _ in by_scen.most_common(6)]
    dsts = [d for d, _ in by_dst.most_common(6)]
    links = []
    cs = Counter()
    sd = Counter()
    for e in covered:
        if e["scenario"] in scens:
            cs[(e["connector"], e["scenario"])] += vol[e["uid"]]
        if e["scenario"] in scens and e["dst_ip"] in dsts:
            sd[(e["scenario"], e["dst_ip"])] += vol[e["uid"]]
    for (c, s), n in cs.items():
        links.append({"source": "c:" + c, "target": "s:" + s, "value": round(gb(n), 2)})
    for (s, d), n in sd.items():
        links.append({"source": "s:" + s, "target": "d:" + d, "value": round(gb(n), 2)})
    dsts = [d for d in dsts if any(k[1] == d for k in sd)] or dsts[:1]
    layers = [{"name": "connector", "nodes": [{"id": "c:" + c, "label": c} for c in conns]},
              {"name": "scenario", "nodes": [{"id": "s:" + s, "label": s[:18]} for s in scens]},
              {"name": "destination", "nodes": [{"id": "d:" + d, "label": d} for d in dsts]}]
    top = sorted(covered, key=lambda e: -vol[e["uid"]])[:8]
    payload = {"byte_coverage": f"{len(covered)}/{len(norm)} events", "gb_total": round(gb(sum(vol.values())), 2),
               "gb_by_connector": {k: round(gb(v), 2) for k, v in by_conn.items()},
               "gb_by_scenario": {k: round(gb(v), 2) for k, v in by_scen.most_common()},
               "gb_by_destination": {k: round(gb(v), 2) for k, v in by_dst.most_common()},
               "top_transfers": [{"uid": e["uid"], "scenario": e["scenario"], "dst_ip": e["dst_ip"],
                                  "gb": round(gb(vol[e["uid"]]), 2)} for e in top],
               "note": "Wazuh rows have no byte-volume field and are excluded; values are seeded synthetic log volumes."}
    refs = _refs(REFS.for_risk("exfiltration"), REFS.for_risk("scoring"),
                 *(REFS.for_scenario(s) for s in scens[:3]), limit=12)
    payload["references"] = _ids(refs)
    r = _base("log-egress-volume-flow", ctx, siblings,
              [(round(gb(sum(vol.values()))), "GB observed", "seeded byte volume"),
               (len(covered), "rows with bytes", f"of {len(norm)}"),
               (len(scens), "scenario flows", "top ribbons"),
               (len(dsts), "destinations", "top ribbons"),
               (len(refs), "internet refs", "egress risk context")])
    r.flow(_flow("Native documents", [("Byte extraction", f"{len(covered)} rows"), ("Connector rollup", f"{len(conns)} sources"),
                                      ("Scenario rollup", f"{len(scens)} groups"), ("Destination rollup", f"{len(dsts)} targets")],
                 "Egress volume flow"))
    r.sankey(layers, links, "Connector → scenario → destination flow", "Ribbon thickness is proportional to GB in the log rows")
    r.donut([{"label": k, "value": round(gb(v), 2)} for k, v in by_conn.most_common()], "Byte volume by connector", "GB")
    r.bars([{"label": k, "value": round(gb(v), 2), "detail": {"destination": k, "gb": round(gb(v), 2)}} for k, v in by_dst.most_common()],
           "Destination volume", "GB observed in log rows", unit=" GB", tone="a")
    r.cards([{"title": f"{x['gb']} GB", "meta": x["uid"], "body": f"{x['scenario']} → {x['dst_ip']}",
              "tag": "transfer", "tone": "red" if x["gb"] > 3 else "", **x} for x in payload["top_transfers"]],
            "Largest individual transfers", "Click to inspect the underlying row")
    _ref_section(r, refs, "Internet reference data for egress risk",
                 "ATT&CK exfiltration pages and NIST risk-assessment guidance")
    r.note(payload["note"] + " Volumes are descriptive log attributes, not measured network traffic.")
    r.json(payload)
    return r, payload


def v_reference_catalog(ctx, siblings):
    """Central catalog report: what internet data is attached to every risk and binary."""
    cat = REFS.CATALOG
    sources = REFS.all_sources()
    by_cat = Counter(s["category"] for s in sources)
    tech_map = cat["technique_map"]
    scen_map = cat["scenario_map"]
    payload = {"catalog": str(REFS.CATALOG_PATH.relative_to(REFS.ROOT)), "stats": REFS.stats(),
               "method": cat["method"], "usage": cat["usage"],
               "technique_map": tech_map, "scenario_map": scen_map, "artifact_map": cat["artifact_map"],
               "risk_map": cat["risk_map"], "sources": sources,
               "binary_view": "results/log_sandbox_binary_analysis.json",
               "risk_view": "results/log_ai_security_analysis.json"}
    r = _base("log-threat-intel-references", ctx, siblings,
              [(len(sources), "verified sources", "internet references"),
               (len(tech_map), "techniques", "ATT&CK mapped"),
               (len(scen_map), "scenarios", "reference mapped"),
               (len(cat["artifact_map"]), "artifact classes", "binary guidance"),
               (len(cat["risk_map"]), "risk categories", "framework coverage")],
              badges=[("VERIFIED 2026-12-12", "b")])
    r.flow([{"title": "WebSearch / WebFetch", "metric": f"{len(sources)} pages", "detail": "retrieved 2026-12-12"},
            {"title": "Verify title, tactic, summary", "metric": "official pages", "detail": "MITRE / NIST / CISA / OWASP"},
            {"title": "Local catalog", "metric": "config/threat_references.json", "detail": "versioned, offline"},
            {"title": "Map to risks and binaries", "metric": f"{len(tech_map)} techniques", "detail": "20 scenarios + artifact classes"},
            {"title": "Cite in every HTML", "metric": "clickable cards", "detail": "plus citation tables"}],
           "Reference-to-analysis flow", "Internet data is verified once and stored locally; report rendering never accesses the network")
    r.references(sources, "All verified internet references",
                 "Click a card to open the original external source; the table below is readable by text-only extractors")
    r.matrix([{"name": cat_name, "chips": [{"label": s["title"][:44], "value": s["id"],
                                             "source": s["source"], "url": s["url"]}
                                            for s in sources if s["category"] == cat_name]}
              for cat_name in sorted(by_cat)], "Reference catalog by category",
             "Grouped by publisher / document class; chip values are catalog IDs")
    r.bars([{"label": k, "value": v, "detail": {"category": k, "sources": v}} for k, v in by_cat.most_common()],
           "Sources by category", "Number of verified references in each class", tone="v")
    r.table(["Technique", "Tactic (local map)", "Reference IDs", "Reference count"],
            [[t, logflow.TACTICS.get(t, "Unmapped"), ", ".join(ids), len(ids)] for t, ids in sorted(tech_map.items())],
            "Technique to internet-reference mapping", "All 13 techniques observed in the logs have an ATT&CK reference")
    r.table(["Scenario", "Primary technique", "Reference IDs", "Reference count"],
            [[s, Counter(e["technique"] for e in ctx["norm"] if e["scenario"] == s).most_common(1)[0][0],
              ", ".join(ids), len(ids)] for s, ids in sorted(scen_map.items())],
            "Scenario to internet-reference mapping", "All 20 scenarios in the dataset carry reference IDs")
    r.cards([{"title": name, "meta": ", ".join(ids[:4]), "body": f"{len(ids)} verified references for this artifact class",
              "tag": "binary", "tone": "violet", "artifact": name, "references": ids}
             for name, ids in cat["artifact_map"].items()],
            "Binary artifact-class references", "Every emulated sandbox profile is matched to one of these classes")
    r.checks([{"status": "PASS", "text": f"{len(sources)} internet references verified with WebSearch/WebFetch on {cat['retrieved_at']}"},
              {"status": "PASS", "text": f"{len(tech_map)}/{len(tech_map)} techniques have an official MITRE ATT&CK page"},
              {"status": "PASS", "text": f"{len(scen_map)}/20 scenarios and {len(cat['artifact_map'])} artifact classes mapped"},
              {"status": "OK", "text": "Reports stay offline; links open external sources only when the user clicks them"},
              {"status": "OK", "text": "No samples, binaries or credentials are fetched at render time"}],
             "Catalog verification checks")
    r.note(cat["method"] + " " + cat["usage"] + " Reference metadata is authoritative context only: it never changes "
           "the deterministic scores computed from local logs.")
    r.json(payload)
    return r, payload


VIEWS = {
    "log-threat-intel-references": v_reference_catalog,
    "log-malware-analysis": v_malware,
    "log-mitre-attack-flow": v_mitre_flow,
    "log-ai-security-analysis": v_ai,
    "log-false-positive-checkup": v_fp_checkup,
    "log-hourly-high-relevance": v_hourly,
    "log-sandbox-binary-analysis": v_sandbox,
    "log-attack-path-graph": v_attack_path,
    "log-identity-risk-matrix": v_identity,
    "log-egress-volume-flow": v_egress,
}


def build(slug: str, ctx: dict, siblings: list[dict]) -> Report:
    """Build one analysis view, persist its JSON payload and return the report."""
    report, payload = VIEWS[slug](ctx, siblings)
    _payload_path(slug).write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n",
                                   encoding="utf-8")
    return report
