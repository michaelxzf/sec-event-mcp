# Triage report template and wording rules

## Sections (in order)

1. `# False-positive triage report` — generation time, correlation source,
   threshold.
2. `## Decision summary` — events analysed, signature groups, ruled out, kept,
   evaluation-only precision/recall/genuine wrongly ruled out, context-masked
   count, correlation-driven ruling count.
3. `## Correlation evidence` — table of the top N rulings: uid (truncated),
   scenario, score, confidence, correlated peer count, context (explicit reason or
   "inferred from correlated peers"/"signal only"), and the rationale truncated
   for readability.
4. `## 3D analysis diagrams` — Markdown links to `fp_3d_analysis_N.html` with
   uid, prediction and score; `fp_3d_analysis_kept.html` when `--include-kept` is
   used.
5. `## Method and limitations` — signal vocabulary, exclusion of
   `verdict`/`ground_truth`/`labels.ground_truth` from features, evaluation-only
   metrics, the "prioritization not proof" caveat, the shared-signature
   inheritance warning, and the fact that diagrams are snapshots.

## Output files

| File | Content |
| --- | --- |
| `results/fp_correlation.json` | all rulings, signals, correlated uids, signature groups, evaluation |
| `results/fp_3d_analysis_N.html` | standalone interactive 3D diagram per selected ruling |
| `results/fp_3d_analysis_kept.html` | contrast diagram for the highest-scoring kept alert |
| `results/fp_triage_report.md` | narrative report |
| `results/fp_triage_summary.json` | paths, counts and evaluation for automation |

`results/*.json` is gitignored; reports and diagrams are local artifacts, not
committed code. Skills and scripts are committed under `.workbuddy/skills/`.

## Wording rules

- Use "plausibly ruled out", "deprioritized", "kept as suspicious" — never
  "proven benign" or "confirmed attack".
- Say "evaluation against the labelled dataset" when quoting precision/recall;
  these numbers validate the logic on synthetic data and must not be presented as
  evidence for an individual ruling.
- Distinguish explicit context from context inferred through correlated peers;
  call out `context_masked: true` findings as lower-confidence.
- Quantify correlation: number of peers, signature group size, context ratio,
  net score vs threshold. Avoid vague "AI thinks this is benign".
- Close with residual risk and the recommendation to retain ruled-out alerts in
  CLS for audit.

## Operating points

| Intent | Flags | Expected result on the 100-event dataset |
| --- | --- | --- |
| Conservative default | `--diagrams 3 --include-kept` | 33 ruled out, 67 kept, precision 1.0, recall 1.0 |
| Context-sparse ablation | `--mask-context-rate 0.5 --threshold 1.5` | 20 ruled out, precision 0.95, recall 0.576, 6 correlation-driven rulings |
| Quick metrics only | `--diagrams 0` | correlation JSON + report, no diagrams |
