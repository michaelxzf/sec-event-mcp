# Correlation engine — vendor mapping

| Flow concept | Datadog | Splunk | This project |
| --- | --- | --- | --- |
| Stage capability | Trace/log correlation by attributes | transaction / stats by fields | `sec_event_mcp/logflow.py` → `stage_correlation_engine` |
| Input | clean canonical events | clean canonical events | output of `log-quality-audit` |
| Output | signature and entity clusters | signature and entity clusters | `results/logflow_correlation_engine.json` |

## Order

4 of 10. Previous: `log-quality-audit`. Next: `log-false-positive-filter`.

## Notes

A signature with both benign and genuine scenarios is a benign-twin group; `benign_context_ratio` estimates how much analyst context the group carries. `cross_source_groups` counts signatures observed in more than one connector.

Cross-check the ordered skill list with `.workbuddy/skills/flow-manifest.json`.
