# MITRE ATT&CK mapping — vendor mapping

| Flow concept | Datadog | Splunk | This project |
| --- | --- | --- | --- |
| Stage capability | Security signals | ES MITRE lookups / risk scores | `sec_event_mcp/logflow.py` → `stage_mitre_mapping` |
| Input | techniques from clusters | techniques from clusters | output of `log-anomaly-baseline` |
| Output | tactic/severity heatmap | tactic/severity heatmap | `results/logflow_mitre_mapping.json` |

## Order

7 of 10. Previous: `log-anomaly-baseline`. Next: `log-incident-timeline`.

## Notes

Lead with tactic distribution and `high_risk_events`; `Unmapped` techniques indicate a gap in the tactic table that should be documented rather than hidden.

Cross-check the ordered skill list with `.workbuddy/skills/flow-manifest.json`.
