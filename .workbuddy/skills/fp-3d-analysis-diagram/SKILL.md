---
name: fp-3d-analysis-diagram
description: Dynamically draw an interactive 3D analysis diagram explaining why an alert is plausibly ruled out as a false positive, from correlation evidence. This skill should be used when asked to visualize a false-positive decision, draw a 3D analysis or correlation diagram, show evidence relationships in 3D, explain a benign ruling graphically, or produce an interactive rationale chart from fp_correlation.json.
---

# 3D False-Positive Analysis Diagram

## Purpose

Turn a correlation ruling into a self-contained, interactive 3D scene that shows
*why* an alert is plausibly ruled out — the evidence nodes, their weights, the
correlated alert peers and the residual risk — instead of a static text answer.
The generator is deterministic and dependency-free: one Python script emits one
standalone HTML file with an inline canvas 3D projection (no CDN, no network).

## When to use

To explain a specific ruling visually, to compare benign and malicious evidence
for one alert, to show the correlation neighbourhood of a signature, or to attach
an interactive diagram to a triage report.

## Workflow

1. To start from a correlation report produced by `fp-correlation-analyst`, run
   from the repository root:

```bash
python3 .workbuddy/skills/fp-3d-analysis-diagram/scripts/draw_3d.py \
  --input results/fp_correlation.json --output results/fp_3d_analysis.html
```

   Without `--uid`, the strongest false-positive ruling is selected. To focus a
   specific alert, add `--uid <uid>` (a kept/genuine alert can also be drawn —
   the header then reads "KEPT AS SUSPICIOUS").
2. To display the result, open the HTML file directly, or serve the directory:
   `python3 -m http.server 8931 --directory results` and open
   `http://127.0.0.1:8931/fp_3d_analysis.html`.
3. To present the diagram, narrate from the focal alert outward: explicit benign
   context first, correlated peers, signature-group density, then malicious
   indicators. Use the on-screen narrative and score gauge as the authoritative
   wording, and close with residual risk — a ruled-out alert is deprioritized,
   not proven innocent.
4. To inspect interactively: drag to rotate (yaw/pitch), wheel to zoom, hover for
   a tooltip, click to pin a node's detail; toggle "Peers" / "Evidence" layers and
   "Auto-rotate"; "Reset view" restores the initial camera.
5. To regenerate after a new correlation run or a different threshold, rerun the
   script with the new `--input`; the payload is embedded in the HTML, so the file
   is a snapshot rather than a live view.

## Visual encoding

Read `references/diagram-spec.md` for the coordinate system, node/edge vocabulary,
colors and the rules that map correlation signals into 3D geometry. In short:
X = correlation time, Y = evidence strength (benign above, malicious below),
Z = connector/source layer; node radius encodes weight; solid colored edges are
evidence, dashed blue edges are correlated peers, thin gray edges are entity peers.

## HTML report

`python3 scripts/regenerate_all.py` regenerates this skill and its self-contained,
animated HTML report `results/fp-3d-analysis-diagram.html`: KPI cards, an explicit analysis-flow
diagram, data-driven charts and a click-to-inspect JSON panel. All reports are listed
in `results/gallery.html`; coverage is asserted from `results/html_index.json`.

## Guardrails

- Do not edit the generated HTML to change a conclusion; change the correlation
  report (threshold, signals) and regenerate instead.
- Keep labels short and never embed credentials or raw event payloads; the script
  truncates message text and writes only normalized evidence strings.
- The diagram is an explanation surface, not an analytical engine: the ruling,
  score and confidence come from `fp-correlation-analyst` and must be reported as
  such.
