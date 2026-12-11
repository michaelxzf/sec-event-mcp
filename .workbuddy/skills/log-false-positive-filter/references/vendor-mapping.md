# False-positive filter — vendor mapping

| Flow concept | Datadog | Splunk | This project |
| --- | --- | --- | --- |
| Stage capability | Monitor muting / Downtime | ES notable event suppression | `sec_event_mcp/logflow.py` → `stage_false_positive_filter` |
| Input | correlation clusters | correlation clusters | output of `log-correlation-engine` |
| Output | evidence-weighted rulings | evidence-weighted rulings | `results/logflow_false_positive_filter.json` |

## Order

5 of 10. Previous: `log-correlation-engine`. Next: `log-anomaly-baseline`.

## Notes

Report ruled-out/kept counts and label precision/recall as validation-only. Use `top_rulings` to explain why specific alerts were deprioritized.

Cross-check the ordered skill list with `.workbuddy/skills/flow-manifest.json`.
