# Schema normalization — vendor mapping

| Flow concept | Datadog | Splunk | This project |
| --- | --- | --- | --- |
| Stage capability | Standard attributes (service, env, host, source, status) | CIM data models / props.conf | `sec_event_mcp/logflow.py` → `stage_schema_normalization` |
| Input | native ECS/CIM/Wazuh documents | native ECS/CIM/Wazuh documents | output of `log-ingest-inventory` |
| Output | canonical attributes | canonical attributes | `results/logflow_schema_normalization.json` |

## Order

2 of 10. Previous: `log-ingest-inventory`. Next: `log-quality-audit`.

## Notes

Read `coverage` for missing canonical fields; `splunk_cim_models` shows how actions were classified into Authentication, Network, Endpoint, Web or Change; `native_field_counts` documents how many distinct native keys were folded.

Cross-check the ordered skill list with `.workbuddy/skills/flow-manifest.json`.
