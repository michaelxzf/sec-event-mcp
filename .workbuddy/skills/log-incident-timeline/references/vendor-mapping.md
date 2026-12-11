# Incident timeline — vendor mapping

| Flow concept | Datadog | Splunk | This project |
| --- | --- | --- | --- |
| Stage capability | Event stream | timechart / transaction | `sec_event_mcp/logflow.py` → `stage_incident_timeline` |
| Input | mapped alerts | mapped alerts | output of `log-mitre-mapping` |
| Output | ordered phases and events | ordered phases and events | `results/logflow_incident_timeline.json` |

## Order

8 of 10. Previous: `log-mitre-mapping`. Next: `log-metrics-dashboard`.

## Notes

Walk phases in order, noting where false positives were ruled out and where high-risk techniques appear. Do not infer causality purely from adjacency.

Cross-check the ordered skill list with `.workbuddy/skills/flow-manifest.json`.
