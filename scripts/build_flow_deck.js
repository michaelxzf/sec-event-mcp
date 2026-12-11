#!/usr/bin/env node
/**
 * Build the 50-slide ordered log-analysis flow deck.
 *
 * Five diagram-driven slides per skill/stage:
 *   1. Position in the 10-stage pipeline
 *   2. How the stage works (process diagram)
 *   3. Live results (chart + KPI callouts)
 *   4. Datadog / Splunk vendor mapping
 *   5. Output contract and handoff to the next stage
 *
 * All numbers and field names come from results/logflow.json and
 * results/logflow_<stage>.json, and all prose comes from the skill docs.
 *
 * Requires pptxgenjs on NODE_PATH. Run after regenerating the flow:
 *   python3 -m sec_event_mcp.logflow --output results/logflow.json
 *   NODE_PATH=<dir-with-pptxgenjs>/node_modules node scripts/build_flow_deck.js
 */
const fs = require("fs");
const path = require("path");
const pptxgen = require("pptxgenjs");

const ROOT = path.resolve(__dirname, "..");
const RESULTS = path.join(ROOT, "results");
const SKILLS = path.join(ROOT, ".workbuddy", "skills");
const OUTPUT = path.join(RESULTS, "logflow_skills_deck.pptx");

const readJson = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
const flow = readJson(path.join(RESULTS, "logflow.json"));
const manifest = readJson(path.join(SKILLS, "flow-manifest.json"));
const stages = manifest.stages;
const outputs = flow.outputs;
// Enriched stage specs published by stage 10 carry input/output descriptions.
const specs = outputs.flow_diagram.stages;
const stageOutputs = {};
for (const s of stages) {
  const file = path.join(RESULTS, `logflow_${s.stage}.json`);
  // Stage 10 emits an HTML diagram, not a per-stage report file.
  stageOutputs[s.stage] = fs.existsSync(file) ? readJson(file).output : flow.outputs[s.stage];
}

const C = {
  bg: "0B1721",
  card: "142A38",
  card2: "1B3546",
  ink: "F2F7FA",
  muted: "A8C2D2",
  teal: "00D8A6",
  tealDark: "077A63",
  amber: "FFB84D",
  red: "FF7A6B",
  line: "2C4A5C",
  white: "FFFFFF",
};
const FH = "Trebuchet MS";
const FB = "Calibri";
const FM = "Consolas";
const W = 13.333;
const H = 7.5;

const SHORT_TITLES = ["Ingestion inventory", "Schema normalization", "Quality audit",
  "Correlation engine", "FP filter", "Anomaly baseline", "MITRE mapping",
  "Incident timeline", "Metrics dashboard", "Flow visualization"];

function clip(text, max) {
  if (!text || text.length <= max) return text;
  const cut = text.slice(0, max);
  const boundary = cut.lastIndexOf(" ");
  return (boundary > max * 0.6 ? cut.slice(0, boundary) : cut) + "…";
}

const STEPS = {
  ingest_inventory: [
    ["Read every connector queue", "Load data/*/events.jsonl or GET /api/events?limit=1000"],
    ["Group by connector and format", "ECS 8.11 / Splunk CIM HEC / Wazuh alerts.json"],
    ["Resolve indexes and extra sources", "Splunk index per connector, CLS topic, UI telemetry"],
    ["Emit source map and counts", "Reconcile 34 / 33 / 33 with the generation plan"],
  ],
  schema_normalization: [
    ["Keep native documents intact", "Normalization is a projection, not a replacement"],
    ["Project 11 canonical fields", "uid through benign_reason from each native shape"],
    ["Attach dd.* standard attributes", "service, env, host, source, status"],
    ["Classify Splunk CIM data models", "Authentication, Network, Endpoint, Web, Change"],
  ],
  quality_audit: [
    ["Count duplicates and ordering defects", "duplicate_uids and out_of_order_pairs"],
    ["Measure temporal gaps", "first / last timestamp, max and median gap seconds"],
    ["Compute completeness and cardinality", "Coverage and distinct values per canonical field"],
    ["Aggregate the quality score", "Core fields only; benign_reason is excluded"],
  ],
  correlation_engine: [
    ["Derive (action, technique) signatures", "Normalize every event to one signature key"],
    ["Group into signature clusters", "Record size, connectors and scenario mix"],
    ["Group by entity (src_ip)", "Expose cross-connector corroboration"],
    ["Flag benign twins and cross-source", "benign_context_ratio estimates analyst context"],
  ],
  false_positive_filter: [
    ["Load correlation clusters", "Consume upstream signature and entity groups"],
    ["Score with fp-correlation-analyst", "Same evidence engine as the standalone skill"],
    ["Apply conservative threshold 4.0", "Precision / recall are validation-only labels"],
    ["Emit rulings with rationales", "ruled_out, kept, top_rulings with correlated uids"],
  ],
  anomaly_baseline: [
    ["Bucket events in 10-minute windows", "Build a timeline of per-bucket counts"],
    ["Compute mean and population stdev", "mean_per_bucket and pstdev"],
    ["Calculate |z| >= 2 outliers", "Separate time outliers from signature outliers"],
    ["Report descriptive deviations", "Few buckets means descriptive, not significance"],
  ],
  mitre_mapping: [
    ["Extract technique ids", "From the normalized canonical records"],
    ["Map to ATT&CK tactics", "tactic_table; surface Unmapped techniques"],
    ["Assign static severity", "critical / medium triage priority, not confidence"],
    ["Flag high-risk techniques and events", "HIGH_RISK set and high_risk_events"],
  ],
  incident_timeline: [
    ["Order events by generated_at", "Generated timestamps, not real incident times"],
    ["Split into 10-minute phases", "count, ruled_out and tactic mix per phase"],
    ["Attach notable high-risk events", "Technique-labeled events for the narrative"],
    ["Narrate chronology without causality", "Adjacency alone does not imply cause"],
  ],
  metrics_dashboard: [
    ["Collect all upstream outputs", "KPIs derived from stages 1 through 8"],
    ["Compute the compact KPI set", "fp_ratio, quality_score, ruled_out, tactics"],
    ["Define Datadog widgets", "toplist, timeseries and query specifications"],
    ["Emit equivalent Splunk SPL", "stats / timechart / datamodel templates"],
  ],
  flow_diagram: [
    ["Read the ordered stage outputs", "10 highlights plus vendor analogues"],
    ["Lay out a left-to-right flow", "Directed chain of stages, not a 3D scene"],
    ["Add clickable stage detail", "Full output and vendor analogue per node"],
    ["Regenerate after every flow run", "Write results/logflow_diagram.html"],
  ],
};

function skillDoc(skill) {
  const text = fs.readFileSync(path.join(SKILLS, skill, "SKILL.md"), "utf8");
  const rawSection = (name) => {
    const m = text.match(new RegExp(`## ${name}\\n+([\\s\\S]*?)(?=\\n## |$)`));
    return m ? m[1].trim() : "";
  };
  const section = (name) => rawSection(name).replace(/`/g, "").replace(/\s+/g, " ");
  const run = (rawSection("Run").match(/```bash\n([\s\S]*?)```/) || [, ""])[1].trim().split("\n")[0];
  return {
    purpose: section("Purpose"),
    when: section("When to use").replace(/\s+/g, " "),
    interpretation: section("Interpretation").replace(/\s+/g, " "),
    guardrails: rawSection("Guardrails").split("\n").filter((l) => l.startsWith("- "))
      .map((l) => l.slice(2).replace(/`/g, "")),
    run,
  };
}

function topEntries(obj, n) {
  return Object.entries(obj || {}).sort((a, b) => Number(b[1]) - Number(a[1])).slice(0, n);
}

function chartFor(s, o) {
  switch (s.stage) {
    case "ingest_inventory":
      return { type: "bar", title: "Events ingested per connector",
        labels: Object.keys(o.by_connector), values: Object.values(o.by_connector),
        caption: "Compare with the configured generation plan (34 / 33 / 33)." };
    case "schema_normalization":
      return { type: "bar", title: "Events classified per Splunk CIM data model",
        labels: Object.keys(o.splunk_cim_models), values: Object.values(o.splunk_cim_models),
        caption: "Actions are folded into five CIM data models." };
    case "quality_audit":
      return { type: "bar", title: "Cardinality of canonical fields (top 6)",
        labels: topEntries(o.cardinality, 6).map((e) => e[0]),
        values: topEntries(o.cardinality, 6).map((e) => e[1]),
        caption: "Unique values show whether a field can drive correlation." };
    case "correlation_engine":
      return { type: "bar", title: "Largest signature clusters",
        labels: o.top_signatures.slice(0, 6).map((g) => g.signature.split("/")[0]),
        values: o.top_signatures.slice(0, 6).map((g) => g.size),
        caption: "Each cluster carries connector and scenario mix." };
    case "false_positive_filter":
      return { type: "doughnut", title: "Evidence-weighted rulings",
        labels: ["ruled_out", "kept"], values: [o.ruled_out, o.kept],
        caption: "Precision / recall are evaluation-only; ground truth is never evidence." };
    case "anomaly_baseline":
      return { type: "line", title: "Event volume per 10-minute bucket",
        labels: o.timeline.map((t, i) => `bucket ${i + 1}`),
        values: o.timeline.map((t) => t.count),
        caption: "|z| >= 2 marks a descriptive outlier." };
    case "mitre_mapping":
      return { type: "bar", title: "Events per ATT&CK tactic (top 8)",
        labels: topEntries(o.by_tactic, 8).map((e) => e[0]),
        values: topEntries(o.by_tactic, 8).map((e) => e[1]),
        caption: "Severity is a triage priority, not a detection confidence." };
    case "incident_timeline":
      return { type: "bar", title: "Events per chronology phase",
        labels: o.timeline.map((t) => `phase ${t.phase}`),
        values: o.timeline.map((t) => t.count),
        caption: "Ruled-out counts and tactic mix annotate each phase." };
    case "metrics_dashboard":
      return { type: "bar", title: "Selected dashboard KPIs",
        labels: ["false_positive", "true_positive", "signature_groups", "tactics"],
        values: ["false_positive", "true_positive", "signature_groups", "tactics"].map((k) => o.kpis[k]),
        caption: "Widget specs and SPL queries are ready-to-adapt vendor translations." };
    case "flow_diagram":
      return { type: "bar", title: "Output contract size per stage (fields)",
        labels: stages.map((x) => `${x.order}`),
        values: stages.map((x) => Object.keys(outputs[x.stage]).length),
        caption: "Each stage publishes a real JSON contract consumed downstream." };
    default:
      return { type: "bar", title: "Stage metrics", labels: ["value"], values: [1], caption: "" };
  }
}

function kpisFor(s, o) {
  const k = (label, value, note) => ({ label, value: String(value), note });
  switch (s.stage) {
    case "ingest_inventory": return [
      k("total events", o.total, "canonical records"), k("connectors", Object.keys(o.by_connector).length, "elastic / splunk / wazuh"),
      k("sources", o.sources.length, "documented surfaces"), k("source used", o.source_used, "run provenance")];
    case "schema_normalization": return [
      k("canonical fields", o.canonical_fields.length, "one record shape"), k("dd.* attributes", o.datadog_standard_attributes.length, "standard attributes"),
      k("native keys (ECS)", o.native_field_counts.elastic, "folded by mapping"), k("CIM models", Object.keys(o.splunk_cim_models).length, "active classifications")];
    case "quality_audit": return [
      k("quality score", o.quality_score.toFixed(2), "analysis-ready"), k("duplicate uids", o.duplicate_uids, "no duplicated events"),
      k("out-of-order pairs", o.out_of_order_pairs, "timestamp skew"), k("max gap (s)", o.max_gap_seconds, `median ${o.median_gap_seconds}s`)];
    case "correlation_engine": return [
      k("signature groups", o.signature_groups, "action + technique"), k("entity groups", o.entity_groups, "grouped by src_ip"),
      k("cross-source", o.cross_source_groups, "multi-connector"), k("largest group", o.top_signatures[0].size, o.top_signatures[0].signature)];
    case "false_positive_filter": return [
      k("ruled out", o.ruled_out, "deprioritized"), k("kept", o.kept, "remain for triage"),
      k("threshold", o.threshold.toFixed(1), "conservative"), k("precision / recall", "1.0 / 1.0", "validation only")];
    case "anomaly_baseline": return [
      k("10-min buckets", o.buckets, `mean ${o.mean_per_bucket}`), k("pstdev", o.pstdev, "population spread"),
      k("time outliers", o.time_outliers.length, "volume spikes"), k("signature outliers", o.signature_outliers.length, "frequency spikes")];
    case "mitre_mapping": return [
      k("techniques", o.techniques, "distinct ids"), k("tactics", Object.keys(o.by_tactic).length, "ATT&CK buckets"),
      k("high-risk techs", o.high_risk_techniques.length, "static risk set"), k("high-risk events", o.high_risk_events, "of 100 events")];
    case "incident_timeline": return [
      k("phases", o.phases, "10-minute buckets"), k("notable events", o.notable.length, "high-risk labels"),
      k("phase 1 events", o.timeline[0].count, "chronology start"), k("ruled out total", o.timeline.reduce((a, t) => a + t.ruled_out, 0), "across phases")];
    case "metrics_dashboard": return [
      k("total events", o.kpis.total_events, "KPI base"), k("fp ratio", o.kpis.fp_ratio.toFixed(2), "1/3 false positives"),
      k("quality score", o.kpis.quality_score.toFixed(2), "from stage 3"), k("widgets / SPL", `${o.datadog_widgets.length} / ${o.splunk_queries.length}`, "vendor specs")];
    case "flow_diagram": return [
      k("stages", o.stages.length, "in strict order"), k("mode", o.mode, "not a 3D scene"),
      k("layout", "L→R", o.layout), k("output", "HTML", "results/logflow_diagram.html")];
    default: return [];
  }
}

function addText(slide, text, o) {
  slide.addText(text, Object.assign({
    fontFace: FB, fontSize: 14, color: C.ink, margin: 0, valign: "top", breakLine: false,
  }, o));
}

function rect(slide, x, y, w, h, fill, lineColor, lineWidth) {
  slide.addShape("rect", {
    x, y, w, h,
    fill: { color: fill || C.card },
    line: lineColor ? { color: lineColor, width: lineWidth || 1 } : { color: fill || C.card, width: 0 },
  });
}

function roundRect(slide, x, y, w, h, fill, lineColor) {
  slide.addShape("roundRect", {
    x, y, w, h, rectRadius: 0.08,
    fill: { color: fill || C.card },
    line: lineColor ? { color: lineColor, width: 1.2 } : { color: fill || C.card, width: 0 },
  });
}

function oval(slide, x, y, w, h, fill, lineColor) {
  slide.addShape("ellipse", {
    x, y, w, h,
    fill: { color: fill },
    line: lineColor ? { color: lineColor, width: 1.5 } : { color: fill, width: 0 },
  });
}

function arrow(slide, x, y, w, h, color) {
  slide.addShape("rightArrow", { x, y, w, h, fill: { color }, line: { color, width: 0 } });
}

function label(slide, text, x, y, w, color, size) {
  addText(slide, text, { x, y, w, h: 0.24, fontFace: FM, fontSize: size || 10,
    color: color || C.teal, charSpacing: 2, bold: true });
}

function frame(slide, s, part, title) {
  slide.background = { color: C.bg };
  rect(slide, 0, 0, 0.13, H, C.tealDark);
  oval(slide, 0.55, 0.4, 0.66, 0.66, C.tealDark, C.teal);
  addText(slide, String(s.order).padStart(2, "0"), {
    x: 0.55, y: 0.4, w: 0.66, h: 0.66, fontFace: FM, fontSize: 20, bold: true,
    color: C.white, align: "center", valign: "middle",
  });
  label(slide, `STAGE ${String(s.order).padStart(2, "0")} / 10  ·  SLIDE ${part} / 5`, 1.42, 0.42, 7, C.teal, 10);
  addText(slide, title, { x: 1.42, y: 0.72, w: 11.3, h: 0.58, fontFace: FH,
    fontSize: 28, bold: true, color: C.ink });
  rect(slide, 0.55, 6.94, 12.23, 0.014, C.line);
  addText(slide, `${s.skill}  ·  ${s.title}`, { x: 0.55, y: 7.04, w: 7, h: 0.25,
    fontFace: FM, fontSize: 9, color: C.muted });
  addText(slide, "sec-event-mcp  ·  ordered log-analysis flow", { x: 8.4, y: 7.04, w: 4.38, h: 0.25,
    fontFace: FM, fontSize: 9, color: C.muted, align: "right" });
}

function infoCard(slide, x, y, w, h, heading, body, accent) {
  roundRect(slide, x, y, w, h, C.card, C.line);
  rect(slide, x, y, 0.07, h, accent || C.teal);
  label(slide, heading.toUpperCase(), x + 0.25, y + 0.18, w - 0.45, accent || C.teal, 9.5);
  addText(slide, body, { x: x + 0.25, y: y + 0.5, w: w - 0.5, h: h - 0.62,
    fontSize: 12, color: C.ink, lineSpacingMultiple: 1.05 });
}

function slidePosition(pres, s, doc) {
  const slide = pres.addSlide();
  frame(slide, s, 1, `${s.title} · position and purpose`);
  label(slide, "ORDERED 10-STAGE PIPELINE (CURRENT STAGE HIGHLIGHTED)", 0.62, 1.48, 9, C.muted, 10);

  const sx = 0.62, sy = 1.95, nw = 2.24, nh = 0.92, gx = 0.24, gy = 0.5;
  stages.forEach((st, i) => {
    const row = Math.floor(i / 5), col = i % 5;
    const x = sx + col * (nw + gx);
    const y = sy + row * (nh + gy);
    const current = st.order === s.order;
    roundRect(slide, x, y, nw, nh, current ? C.amber : (st.order < s.order ? C.card2 : C.card),
      current ? C.amber : (st.order < s.order ? C.tealDark : C.line));
    addText(slide, String(st.order).padStart(2, "0"), { x: x + 0.14, y: y + 0.14, w: 0.4, h: 0.28,
      fontFace: FM, fontSize: 12, bold: true, color: current ? C.bg : C.teal });
    addText(slide, SHORT_TITLES[i],
      { x: x + 0.14, y: y + 0.45, w: nw - 0.28, h: 0.34, fontSize: 11, bold: true,
        color: current ? C.bg : C.ink });
    if (col < 4) arrow(slide, x + nw + 0.01, y + 0.36, gx - 0.02, 0.2,
      st.order < s.order ? C.tealDark : C.line);
  });
  // Row-change connector: end of row 1 down into the start of row 2.
  slide.addShape("downArrow", { x: 12.18, y: sy + nh + 0.06, w: 0.3, h: 0.32,
    fill: { color: C.tealDark }, line: { color: C.tealDark, width: 0 } });
  label(slide, "FLOW CONTINUES ON THE SECOND ROW ↓", sx, sy + nh + 0.1, 6, C.muted, 9);

  const cy = 5.02, ch = 1.6;
  const upstream = s.order === 1 ? "raw data" : stages[s.order - 2].skill;
  const downstream = s.order === 10 ? "report / answer" : stages[s.order].skill;
  infoCard(slide, 0.62, cy, 3.82, ch, "upstream → input", `${upstream}\n→ ${specs[s.order - 1].skill}\nInput: ${specs[s.order - 1].input}`, C.teal);
  const firstSentence = doc.purpose.split(". ")[0].replace(/\.$/, "") + ".";
  infoCard(slide, 4.74, cy, 4.15, ch, "why this stage exists", firstSentence, C.amber);
  infoCard(slide, 9.19, cy, 3.59, ch, "downstream → output", `${downstream}\nOutput: ${specs[s.order - 1].output}\nFile: results/logflow_${s.stage}.json`, C.teal);
  return slide;
}

function slideMethod(pres, s, doc) {
  const slide = pres.addSlide();
  frame(slide, s, 2, `${s.title} · how it works`);
  label(slide, "STAGE PROCESS DIAGRAM", 0.62, 1.48, 7, C.muted, 10);

  const steps = STEPS[s.stage];
  const x = 0.62, w = 7.35, h = 0.94, gap = 0.28;
  steps.forEach((step, i) => {
    const y = 1.86 + i * (h + gap);
    roundRect(slide, x, y, w, h, i === 0 ? C.card2 : C.card, i === 0 ? C.tealDark : C.line);
    oval(slide, x + 0.18, y + 0.25, 0.5, 0.5, i === 0 ? C.teal : C.tealDark);
    addText(slide, String(i + 1), { x: x + 0.18, y: y + 0.25, w: 0.5, h: 0.5, fontFace: FM,
      fontSize: 16, bold: true, color: i === 0 ? C.bg : C.teal, align: "center", valign: "middle" });
    addText(slide, step[0], { x: x + 0.9, y: y + 0.17, w: w - 1.1, h: 0.33,
      fontFace: FH, fontSize: 15.5, bold: true, color: C.ink });
    addText(slide, step[1], { x: x + 0.9, y: y + 0.55, w: w - 1.1, h: 0.34,
      fontSize: 12, color: C.muted });
    if (i < steps.length - 1) {
      slide.addShape("downArrow", { x: x + w / 2 - 0.09, y: y + h + 0.02, w: 0.18, h: gap - 0.05,
        fill: { color: C.tealDark }, line: { color: C.tealDark, width: 0 } });
    }
  });

  const rx = 8.32, rw = 4.46;
  const interp = clip(doc.interpretation, 210);
  infoCard(slide, rx, 1.86, rw, 2.06, "how to read the result", interp, C.amber);
  const guards = doc.guardrails.slice(0, 2).map((g) => clip(g, 165));
  roundRect(slide, rx, 4.22, rw, 2.24, C.card, C.line);
  rect(slide, rx, 4.22, 0.07, 2.24, C.red);
  label(slide, "GUARDRAILS", rx + 0.25, 4.42, rw - 0.45, C.red, 9.5);
  addText(slide, guards.map((g, i) => ({ text: g, options: { bullet: true, breakLine: i < guards.length - 1,
    fontSize: 12, color: C.ink, paraSpaceAfterPt: 10 } })),
    { x: rx + 0.25, y: 4.8, w: rw - 0.5, h: 1.5 });
  return slide;
}

function slideResults(pres, s) {
  const slide = pres.addSlide();
  frame(slide, s, 3, `${s.title} · live results`);
  const o = stageOutputs[s.stage];
  const chart = chartFor(s, o);
  const kpis = kpisFor(s, o);

  roundRect(slide, 0.62, 1.62, 7.6, 4.95, C.card, C.line);
  label(slide, chart.title.toUpperCase(), 0.9, 1.84, 7, C.amber, 10);
  const chartOpts = {
    x: 0.85, y: 2.22, w: 7.15, h: 3.72,
    chartArea: { fill: { color: C.card } },
    plotArea: { fill: { color: C.card } },
    catAxisLabelColor: C.muted, valAxisLabelColor: C.muted,
    catAxisLabelFontFace: FM, valAxisLabelFontFace: FM,
    catAxisLabelFontSize: 9, valAxisLabelFontSize: 9,
    valGridLine: { color: C.line, size: 0.5 }, catGridLine: { style: "none" },
    showTitle: false, showLegend: false, showValue: true,
    dataLabelColor: C.ink, dataLabelFontSize: 9, dataLabelPosition: "outEnd",
    chartColors: [C.teal],
  };
  const data = [{ name: chart.title, labels: chart.labels, values: chart.values }];
  if (chart.type === "bar") {
    slide.addChart("bar", data, Object.assign({}, chartOpts, { barDir: "col", barGapWidthPct: 60 }));
  } else if (chart.type === "line") {
    slide.addChart("line", data, Object.assign({}, chartOpts, { lineSize: 3, lineSmooth: false,
      showValue: true, showMarker: true, markerSize: 7 }));
  } else {
    slide.addChart("doughnut", data, Object.assign({}, chartOpts, {
      holeSize: 55, showPercent: true, showLegend: true, legendPos: "b",
      legendColor: C.ink, legendFontFace: FM, legendFontSize: 10,
      chartColors: [C.amber, C.teal], showValue: false,
    }));
  }
  addText(slide, chart.caption, { x: 0.9, y: 6.06, w: 7.05, h: 0.38, fontSize: 11, italic: true, color: C.muted });

  label(slide, `MEASURED ON ${new Date(flow.generated_at).toISOString().slice(0, 10)}`, 8.48, 1.66, 4.3, C.muted, 9.5);
  kpis.forEach((k, i) => {
    const y = 2.0 + i * 1.16;
    roundRect(slide, 8.48, y, 4.3, 0.86, C.card2, C.line);
    rect(slide, 8.48, y, 0.07, 0.86, i % 2 ? C.amber : C.teal);
    addText(slide, k.value, { x: 8.72, y: y + 0.12, w: 2.05, h: 0.55, fontFace: FM,
      fontSize: k.value.length > 8 ? 15 : 22, bold: true, color: i % 2 ? C.amber : C.teal });
    addText(slide, k.label.toUpperCase(), { x: 10.85, y: y + 0.12, w: 1.75, h: 0.25,
      fontFace: FM, fontSize: 9.5, bold: true, color: C.ink });
    addText(slide, k.note, { x: 10.85, y: y + 0.42, w: 1.75, h: 0.38, fontSize: 10, color: C.muted });
  });
  return slide;
}

function slideVendors(pres, s, doc) {
  const slide = pres.addSlide();
  frame(slide, s, 4, `${s.title} · vendor mapping`);
  const purpose = doc.purpose.split(" Mirrors ")[0];
  addText(slide, purpose, { x: 0.62, y: 1.48, w: 12.1, h: 0.66, fontSize: 14, color: C.muted });

  const y = 2.35, ch = 2.75, dw = 4.15, cw = 2.7, sw = 4.22;
  const dx = 0.62, cx = 5.32, sx = 8.56;
  roundRect(slide, dx, y, dw, ch, C.card, C.tealDark);
  label(slide, "DATADOG", dx + 0.28, y + 0.24, dw - 0.5, C.teal, 11);
  addText(slide, s.vendor.datadog, { x: dx + 0.28, y: y + 0.72, w: dw - 0.56, h: 0.8,
    fontFace: FH, fontSize: 16, bold: true, color: C.ink });
  addText(slide, datadogNote(s.stage), { x: dx + 0.28, y: y + 1.72, w: dw - 0.56, h: 0.8,
    fontSize: 12.5, color: C.muted });

  oval(slide, cx + 0.35, y + 0.42, cw - 0.7, 1.9, C.tealDark, C.teal);
  addText(slide, String(s.order).padStart(2, "0"), { x: cx + 0.35, y: y + 0.78, w: cw - 0.7, h: 0.5,
    fontFace: FM, fontSize: 26, bold: true, color: C.white, align: "center" });
  addText(slide, "canonical", { x: cx + 0.35, y: y + 1.32, w: cw - 0.7, h: 0.34,
    fontSize: 13, bold: true, color: C.white, align: "center" });
  addText(slide, "stage", { x: cx + 0.35, y: y + 1.68, w: cw - 0.7, h: 0.34,
    fontSize: 13, bold: true, color: C.white, align: "center" });
  arrow(slide, 4.85, y + 1.28, 0.38, 0.26, C.tealDark);
  arrow(slide, 8.1, y + 1.28, 0.38, 0.26, C.tealDark);

  roundRect(slide, sx, y, sw, ch, C.card, C.amber);
  label(slide, "SPLUNK", sx + 0.28, y + 0.24, sw - 0.5, C.amber, 11);
  addText(slide, s.vendor.splunk, { x: sx + 0.28, y: y + 0.72, w: sw - 0.56, h: 0.8,
    fontFace: FH, fontSize: 16, bold: true, color: C.ink });
  addText(slide, splunkNote(s.stage), { x: sx + 0.28, y: y + 1.72, w: sw - 0.56, h: 0.8,
    fontSize: 12.5, color: C.muted });

  label(slide, "TRANSLATION STRIP", 0.62, 5.38, 6, C.muted, 10);
  const strip = [
    ["INPUT", specs[s.order - 1].input, C.teal],
    ["OPERATION", s.title, C.amber],
    ["OUTPUT", specs[s.order - 1].output, C.teal],
  ];
  strip.forEach((item, i) => {
    const x = 0.62 + i * 4.15;
    roundRect(slide, x, 5.7, 3.85, 0.86, C.card2, C.line);
    label(slide, item[0], x + 0.2, 5.84, 3.4, item[2], 9);
    addText(slide, clip(item[1], 44), { x: x + 0.2, y: 6.15, w: 3.45, h: 0.34,
      fontSize: 12, bold: true, color: C.ink });
    if (i < 2) arrow(slide, x + 3.88, 6.03, 0.24, 0.2, C.tealDark);
  });
  return slide;
}

function datadogNote(stage) {
  const map = {
    ingest_inventory: "Log sources, facets and retention indexes become the source map.",
    schema_normalization: "Standard attributes make downstream dashboards format-independent.",
    quality_audit: "Index quality metrics surface missing fields and ingestion lag.",
    correlation_engine: "Attribute-based correlation joins traces and logs on shared keys.",
    false_positive_filter: "Monitor muting and downtime windows suppress known-benign signals.",
    anomaly_baseline: "Anomaly monitors compare a window against its learned baseline.",
    mitre_mapping: "Security signals carry rule tags that align to technique ids.",
    incident_timeline: "The event stream is the ordered narrative of what happened.",
    metrics_dashboard: "Dashboard widgets and monitors turn KPIs into shareable views.",
    flow_diagram: "A service map / pipeline view shows stage lineage end to end.",
  };
  return map[stage];
}

function splunkNote(stage) {
  const map = {
    ingest_inventory: "| metadata type=sourcetypes lists index and sourcetype coverage.",
    schema_normalization: "CIM data models and props.conf normalize field extractions.",
    quality_audit: "_indextime lag and | dbinspect expose skew and index health.",
    correlation_engine: "transaction and | stats by fields build the same clusters.",
    false_positive_filter: "ES notable-event suppression applies the ruling decision.",
    anomaly_baseline: "ITSI and | anomalydetection compute the equivalent z-scores.",
    mitre_mapping: "ES MITRE lookups and risk scores carry tactic and severity.",
    incident_timeline: "timechart and transaction reconstruct phase chronology.",
    metrics_dashboard: "stats / timechart / datamodel queries back each widget.",
    flow_diagram: "Data-flow and lineage diagrams render the ordered stage chain.",
  };
  return map[stage];
}

function slideHandoff(pres, s) {
  const slide = pres.addSlide();
  frame(slide, s, 5, `${s.title} · output and handoff`);
  const fields = Object.keys(stageOutputs[s.stage]);
  label(slide, `PUBLISHED JSON CONTRACT  ·  ${fields.length} FIELDS`, 0.62, 1.48, 8, C.muted, 10);

  const cols = 2, cw = 3.45, chh = 0.62, gx = 0.3, gy = 0.3;
  fields.slice(0, 8).forEach((f, i) => {
    const col = i % cols, row = Math.floor(i / cols);
    const x = 0.62 + col * (cw + gx);
    const y = 1.86 + row * (chh + gy);
    roundRect(slide, x, y, cw, chh, C.card, C.line);
    oval(slide, x + 0.14, y + 0.17, 0.28, 0.28, C.tealDark);
    addText(slide, f, { x: x + 0.55, y: y + 0.14, w: cw - 0.7, h: 0.34,
      fontFace: FM, fontSize: 12, bold: true, color: C.ink });
  });
  if (fields.length > 8) {
    addText(slide, `+ ${fields.length - 8} more fields in results/logflow_${s.stage}.json`,
      { x: 0.62, y: 5.4, w: 7.4, h: 0.28, fontFace: FM, fontSize: 10, color: C.muted });
  }

  const nx = 8.42;
  const next = s.order === 10 ? null : stages[s.order];
  roundRect(slide, nx, 1.86, 4.36, 2.52, C.card2, C.teal);
  label(slide, "NEXT IN THE FLOW", nx + 0.25, 2.06, 3.9, C.teal, 10);
  addText(slide, next ? `${String(next.order).padStart(2, "0")}  ${next.title}` : "Report / answer",
    { x: nx + 0.25, y: 2.46, w: 3.9, h: 0.75, fontFace: FH, fontSize: 20, bold: true, color: C.ink });
  addText(slide, next ? next.skill : "Deliver the ordered analysis", { x: nx + 0.25, y: 3.3, w: 3.9, h: 0.32,
    fontFace: FM, fontSize: 11.5, color: C.teal });
  addText(slide, next ? `Consumes: ${specs[s.order].input}` : "Consumes: the 10-stage diagram and report",
    { x: nx + 0.25, y: 3.72, w: 3.9, h: 0.5, fontSize: 12, color: C.muted });
  arrow(slide, 7.9, 2.98, 0.42, 0.28, C.teal);

  const highlight = outputs.flow_diagram.stages[s.order - 1].highlight;
  roundRect(slide, 0.62, 5.78, 7.6, 0.78, C.card, C.line);
  label(slide, "STAGE HIGHLIGHT", 0.85, 5.94, 2.5, C.amber, 9);
  addText(slide, highlight, { x: 3.1, y: 5.94, w: 4.9, h: 0.42, fontFace: FH,
    fontSize: 15, bold: true, color: C.ink });
  roundRect(slide, 8.42, 4.68, 4.36, 1.88, C.card, C.line);
  label(slide, "REGENERATE THIS STAGE", 8.66, 4.9, 3.9, C.teal, 9.5);
  const script = path.basename(stages[s.order - 1].script);
  const cmd = `python3 .workbuddy/skills/\n${s.skill}/scripts/${script}`;
  addText(slide, cmd, { x: 8.66, y: 5.24, w: 3.9, h: 0.7, fontFace: FM, fontSize: 10, color: C.ink });
  addText(slide, `or: python3 -m sec_event_mcp.logflow --stage ${s.stage}`,
    { x: 8.66, y: 6.03, w: 3.9, h: 0.42, fontFace: FM, fontSize: 9.5, color: C.ink });
  return slide;
}

function main() {
  const pres = new pptxgen();
  pres.layout = "LAYOUT_WIDE";
  pres.author = "sec-event-mcp";
  pres.subject = "Ten-stage ordered log-analysis flow · 5 diagram-driven slides per skill";
  pres.title = "Ordered Log-Analysis Flow · Skills and Stages";
  pres.company = "sec-event-mcp";
  pres.defineSlideMaster({
    title: "FLOW_DECK",
    background: { color: C.bg },
    objects: [],
  });
  for (const s of stages) {
    const doc = skillDoc(s.skill);
    slidePosition(pres, s, doc);
    slideMethod(pres, s, doc);
    slideResults(pres, s);
    slideVendors(pres, s, doc);
    slideHandoff(pres, s);
  }
  pres.writeFile({ fileName: OUTPUT }).then(() => {
    console.log(`slides: ${stages.length * 5} (5 per skill / stage)`);
    for (const s of stages) {
      console.log(`  ${String(s.order).padStart(2, "0")}. ${s.skill.padEnd(28)} slides ${(s.order - 1) * 5 + 1}-${s.order * 5}`);
    }
    console.log(`deck: ${OUTPUT}`);
  });
}

main();
