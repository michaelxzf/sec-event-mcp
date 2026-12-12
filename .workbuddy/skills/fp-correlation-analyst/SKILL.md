---
name: fp-correlation-analyst
description: Correlate synthetic SIEM alerts across Elastic, Splunk and Wazuh to rule out plausible false positives using benign operational context, shared signature groups, entity proximity and MITRE risk. This skill should be used when asked to filter false positives, triage alerts, explain why an alert is benign, correlate security logs, assess benign_reason evidence, or produce evidence-weighted false-positive rulings with confidence and rationale.
---

# False-Positive Correlation Analyst

## Purpose

Turn a set of alerts into evidence-weighted rulings. The logic is a deterministic
expert system — transparent, reproducible and auditable — not an opaque model
call. Each ruling carries a score, confidence, the signals that produced it, the
correlated alert ids and a plain-language rationale suitable for "why is this
plausibly ruled out".

## When to use

To filter a labelled or unlabelled dataset of security alerts, to explain why a
specific alert is benign, to find benign twins of a malicious signature, or to
measure how well correlation recovers false-positive explanations when analyst
context is missing.

## Data sources

- Live: `GET /api/events?limit=1000` on `http://43.173.160.204:8088` (Basic auth,
  password from `SEC_EVENT_WEB_PASSWORD`; never hardcode credentials).
- Local: `data/<connector>/events.jsonl` via `--source local --data-dir data`.
- Offline: a saved `/api/events` JSON response via `--input <file>`.
- Optional CLS enrichment: `POST /api/cls/query` with CQL such as
  `verdict:false_positive AND technique:T1110` or the `cls_search_logs` MCP tool.

## Workflow

1. To produce rulings, run the bundled script from the repository root:

```bash
SEC_EVENT_WEB_PASSWORD=<password> python3 \
  .workbuddy/skills/fp-correlation-analyst/scripts/correlate.py \
  --output results/fp_correlation.json
```

2. To inspect the result, read `results/fp_correlation.json`: `rulings[]` holds
   `prediction`, `score`, `confidence`, `signals[]`, `correlated_uids[]`,
   `rationale`, `signature_group_context_ratio`; `summary.evaluation_only` holds
   precision/recall against ground truth. Report `ruled_out`, `kept` and the
   evaluation numbers, and explicitly label evaluation metrics as dataset
   validation, not as evidence used for any ruling.
3. To explain one alert, find its `uid` in `rulings[]`, then present its benign
   signals first, its malicious signals second, its correlated peers third, and
   finish with the net score versus the threshold. Use "plausibly ruled out",
   never "proven benign".
4. To test whether correlation (rather than explicit context) carries the signal,
   run the ablation:

```bash
SEC_EVENT_WEB_PASSWORD=<password> python3 \
  .workbuddy/skills/fp-correlation-analyst/scripts/correlate.py \
  --mask-context-rate 0.5 --threshold 1.5 --output results/fp_correlation_sparse.json
```

   Compare recall/precision with the default run and count rulings with
   `context_masked: true` — those are correlation-driven findings.
5. To hand off to visual explanation, pass the JSON to the
   `fp-3d-analysis-diagram` skill, or use the `fp-triage-workflow` skill for the
   complete chain.

## Signal vocabulary

Read `references/correlation-rules.md` for weights, signature grouping, entity
proximity, risk techniques and the calibration table. In short: explicit benign
context is strongest, correlated peers sharing `(action, technique)` are next,
signature-group context density adds support, allowlist language in the alert
message adds support, and high-risk MITRE techniques plus absence of any context
push toward keeping the alert.

## HTML report

`python3 scripts/regenerate_all.py` regenerates this skill and its self-contained,
animated HTML report `results/fp-correlation-analyst.html`: KPI cards, an explicit analysis-flow
diagram, data-driven charts and a click-to-inspect JSON panel. All reports are listed
in `results/gallery.html`; coverage is asserted from `results/html_index.json`.

## Guardrails

- `verdict`, `ground_truth` and `labels.ground_truth` are excluded from all
  features; they appear in output only for the evaluation block. Never treat
  them as correlation evidence.
- `scenario` is used as a detection-signature identity, not as a label.
- A ruling is a prioritization decision, not proof of innocence; keep the alert
  when evidence is thin, and state the residual risk.
- Separate "context present" from "context inferred": a `context_masked:true`
  ruling or one with no `benign_reason` depends on correlation and should be
  described as lower-confidence.
