# Log quality audit — vendor mapping

| Flow concept | Datadog | Splunk | This project |
| --- | --- | --- | --- |
| Stage capability | Log indexes and quality metrics | _indextime lag / | dbinspect | `sec_event_mcp/logflow.py` → `stage_quality_audit` |
| Input | canonical attributes | canonical attributes | output of `log-schema-normalization` |
| Output | completeness, skew, cardinality | completeness, skew, cardinality | `results/logflow_quality_audit.json` |

## Order

3 of 10. Previous: `log-schema-normalization`. Next: `log-correlation-engine`.

## Notes

A `quality_score` near 1.0 with `duplicate_uids: 0` and `out_of_order_pairs: 0` means the dataset is analysis-ready. Large `max_gap_seconds` or low completeness for core fields means correlation and anomaly results need qualification.

Cross-check the ordered skill list with `.workbuddy/skills/flow-manifest.json`.
