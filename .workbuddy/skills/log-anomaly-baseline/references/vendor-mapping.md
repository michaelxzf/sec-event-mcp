# Anomaly baseline — vendor mapping

| Flow concept | Datadog | Splunk | This project |
| --- | --- | --- | --- |
| Stage capability | Anomaly monitors | ITSI / | anomalydetection | `sec_event_mcp/logflow.py` → `stage_anomaly_baseline` |
| Input | rulings and time buckets | rulings and time buckets | output of `log-false-positive-filter` |
| Output | z-score outliers | z-score outliers | `results/logflow_anomaly_baseline.json` |

## Order

6 of 10. Previous: `log-false-positive-filter`. Next: `log-mitre-mapping`.

## Notes

Outliers are |z| >= 2. Report both time and signature outliers; a uniformly generated dataset can legitimately show zero time outliers but a few signature outliers.

Cross-check the ordered skill list with `.workbuddy/skills/flow-manifest.json`.
