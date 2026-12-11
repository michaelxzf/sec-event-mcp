# Flow visualization — vendor mapping

| Flow concept | Datadog | Splunk | This project |
| --- | --- | --- | --- |
| Stage capability | Service map / pipeline view | Data flow / lineage diagrams | `sec_event_mcp/logflow.py` → `stage_flow_diagram` |
| Input | ordered stage outputs | ordered stage outputs | output of `log-metrics-dashboard` |
| Output | interactive flow diagram | interactive flow diagram | `results/logflow_flow_diagram.json` |

## Order

10 of 10. Previous: `log-metrics-dashboard`. Next: `report / answer`.

## Notes

Present stages in order with their highlight metrics; click a stage to inspect its full output and vendor analogue.

Cross-check the ordered skill list with `.workbuddy/skills/flow-manifest.json`.
