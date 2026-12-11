# Metrics dashboard — vendor mapping

| Flow concept | Datadog | Splunk | This project |
| --- | --- | --- | --- |
| Stage capability | Dashboard widgets / monitors | stats / timechart / datamodel | `sec_event_mcp/logflow.py` → `stage_metrics_dashboard` |
| Input | all stage outputs | all stage outputs | output of `log-incident-timeline` |
| Output | KPIs and dashboard widgets | KPIs and dashboard widgets | `results/logflow_metrics_dashboard.json` |

## Order

9 of 10. Previous: `log-incident-timeline`. Next: `log-flow-diagram`.

## Notes

Report `fp_ratio`, `quality_score`, `ruled_out`, `signature_groups` and `tactics` together; widget and SPL specs are ready-to-adapt vendor translations.

Cross-check the ordered skill list with `.workbuddy/skills/flow-manifest.json`.
