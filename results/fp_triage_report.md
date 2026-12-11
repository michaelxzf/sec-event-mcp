# False-positive triage report

Generated 2026-12-11T15:48:28+00:00 · source `api:http://43.173.160.204:8088/api/events?limit=1000` · threshold 4.0

## Decision summary

- Events analysed: **100**, signature groups: **25**
- Plausibly ruled out: **33**; kept as suspicious: **67**
- Evaluation only (labels never used as features): precision **1.0**, recall **1.0**, genuine wrongly ruled out **0**
- Context-masked events: **0**; correlation-driven rulings: **0**

## Correlation evidence

| UID | Scenario | Score | Confidence | Peers | Context | Why plausibly ruled out |
| --- | --- | --- | --- | --- | --- | --- |
| `waz-20261211-0021-3f37c8074a…` | approved_vuln_scanner | 9.1 | 0.99 | 1 | Source is the registered Qualys scanner in the approved change window | Ruled out plausibly: Source is the registered Qualys scanner in the approved change window; benign operational language in context or alert message; 1 |
| `spl-20261211-0002-2d00031627…` | browser_doh_traffic | 8.5 | 0.99 | 1 | Browser DNS-over-HTTPS feature enabled by endpoint policy | Ruled out plausibly: Browser DNS-over-HTTPS feature enabled by endpoint policy; benign operational language in context or alert message; 1 peer(s) sha |
| `ela-20261211-0004-91e8a87a22…` | approved_vuln_scanner | 8.5 | 0.99 | 1 | Source is the registered Qualys scanner in the approved change window | Ruled out plausibly: Source is the registered Qualys scanner in the approved change window; benign operational language in context or alert message; 1 |

## 3D analysis diagrams

- [fp_3d_analysis_1.html](fp_3d_analysis_1.html) — `waz-20261211-0021-3f37c8074ae6` · false_positive · score 9.1
- [fp_3d_analysis_2.html](fp_3d_analysis_2.html) — `spl-20261211-0002-2d000316278a` · false_positive · score 8.5
- [fp_3d_analysis_3.html](fp_3d_analysis_3.html) — `ela-20261211-0004-91e8a87a2263` · false_positive · score 8.5
- [fp_3d_analysis_kept.html](fp_3d_analysis_kept.html) — `spl-20261211-0012-cfe495220ab3` · true_positive · score 3.8

## Method and limitations

Rulings come from the deterministic expert system in `fp-correlation-analyst`: explicit benign context, correlated peers sharing `(action, technique)`, signature-group context density, allowlist language and MITRE risk. `verdict`, `ground_truth` and `labels.ground_truth` are excluded from features; the evaluation block is dataset validation only.

A ruling is a prioritization decision, not proof of innocence. Alerts sharing a signature with benign twins must not inherit their explanation without a shared entity or context peer; keep such alerts when evidence is thin. Diagrams are snapshots of this correlation report and must be regenerated after a new run.
