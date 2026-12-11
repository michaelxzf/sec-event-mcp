# Correlation rules, weights and calibration

## Normalized feature set

`scripts/correlate.py` flattens each native document (ECS 8.11, Splunk CIM/HEC,
Wazuh `alerts.json`) into: `uid`, `connector`, `scenario`, `action`, `technique`,
`src_ip`, `dst_ip`, `user`, `host`, `message`, `benign_reason`, `generated_at`.

| Native source | Normalized field |
| --- | --- |
| elastic `event.action`, `threat.technique.id`, `source.ip`, `labels.benign_reason` | `action`, `technique`, `src_ip`, `benign_reason` |
| splunk `event.action`, `event.mitre_technique`, `event.src`, `event.benign_reason` | same |
| wazuh `data.action`, `rule.mitre.id`, `data.srcip`, `labels.benign_reason` | same |

Excluded from features: `verdict`, `ground_truth`, `labels.ground_truth`,
`labels.scenario`. `ground_truth` is carried in output only to compute
`summary.evaluation_only`.

## Correlation groups

- **Signature group**: key `(action, technique)`. Benign and genuine alerts share
  these groups by design (benign twins), e.g. `logon-failure-then-success/T1110`
  or `sudo-to-root/T1548`. This is the primary correlation axis.
- **Entity proximity**: key `src_ip`; peers within `--window-minutes` (default 60)
  are listed as `nearby_uids`. Shared `src_ip`, `user` or `host` with a context
  peer strengthens the inferred benign explanation.
- **Cross-source corroboration**: the set of connectors present in a signature
  group; a signature seen in several connectors without any benign context is a
  mild malicious indicator.

## Signals

| Signal | Weight | Direction | Trigger |
| --- | --- | --- | --- |
| `explicit_benign_context` | +4.0 | benign | `benign_reason` present (ticket, allowlist, change window, backup schedule, health probe, CI role, approved exercise) |
| `allowlist_language` | +1.5 | benign | benign operational language in context or alert message |
| `correlated_benign_context` | +1.0 per distinct context, +0.6 shared `src_ip`, +0.6 shared `user`/`host`, capped +3.0 | benign | peer in the same signature group with benign context |
| `signature_group_context_ratio` | +2.0 × ratio, ratio in [0,1] | benign | fraction of the signature group carrying benign context |
| `high_risk_technique` | −1.5 | malicious | technique in `T1059, T1505.003, T1548, T1041, T1105, T1078, T1021, T1496` |
| `no_context_or_correlation` | −0.8 | malicious | no explicit context and no correlated benign peer |
| `cross_source_without_context` | −0.8 | malicious | signature in ≥2 connectors with zero benign context |

`prediction = false_positive` when the net score ≥ `threshold`;
`confidence = min(0.99, 0.5 + |score − threshold| / 6)`.

## Calibration on the 100-event dataset

Run: `SEC_EVENT_WEB_PASSWORD=<password> python3 scripts/correlate.py`
(with `--mask-context-rate` for the context-sparse ablation).

| Mode | Threshold | Ruled out | Precision | Recall | Genuine wrongly ruled out |
| --- | --- | --- | --- | --- | --- |
| default | 4.0 | 33 | 1.000 | 1.000 | 0 |
| default | 3.0 | 34 | 0.971 | 1.000 | 1 |
| default | 1.5 | 37 | 0.892 | 1.000 | 4 |
| 50% context masked | 4.0 | 13 | 1.000 | 0.394 | 0 |
| 50% context masked | 1.5 | 20 | 0.950 | 0.576 | 1 |

Score separation in default mode: false positives 4.4–9.1, genuine alerts
−3.1–3.8. In the 50%-masked, threshold 1.5 run, 6 of the 20 rulings have
`context_masked: true`, i.e. they were reached only through correlated peers and
signature-group context density. Use threshold 4.0 for conservative filtering;
lower it only when analyst context is known to be sparse and a small number of
false rulings is acceptable.

## Interpreting a ruling

Read signals in this order: explicit context → correlated peers → group density →
allowlist language → malicious indicators. State the correlated uids, the
signature group size and its context ratio, and the net score vs threshold.
Close with residual risk: a ruled-out alert should still be retained in CLS for
audit, and a genuinely suspicious alert sharing a signature with benign twins
must not inherit their explanation without a shared entity or context peer.
