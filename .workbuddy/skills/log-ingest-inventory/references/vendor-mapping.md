# Ingestion inventory — vendor mapping

| Flow concept | Datadog | Splunk | This project |
| --- | --- | --- | --- |
| Stage capability | Log sources, facets and indexes | | metadata type=sourcetypes / indexes | `sec_event_mcp/logflow.py` → `stage_ingest_inventory` |
| Input | raw events | raw events | output of `raw data` |
| Output | source map and counts | source map and counts | `results/logflow_ingest_inventory.json` |

## Order

1 of 10. Previous: `raw data`. Next: `log-schema-normalization`.

## Notes

Compare `by_connector` with the configured generation plan (34/33/33). A mismatch means an ingestion or reset issue; `source_used` tells whether this run read the live API, local files or a saved JSON file.

Cross-check the ordered skill list with `.workbuddy/skills/flow-manifest.json`.
