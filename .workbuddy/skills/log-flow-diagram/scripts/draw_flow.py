#!/usr/bin/env python3
"""Generate a standalone interactive flow diagram of the ten-stage log-analysis pipeline.

Flat, ordered, left-to-right flow (deliberately not a 3D scene): stage cards,
directional arrows, per-stage highlight metrics, Datadog/Splunk analogues and a
click-to-inspect panel with the stage's full output.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Log analysis flow · 10 stages</title>
<style>
:root { --bg:#070d18; --card:#0f192b; --card2:#132038; --border:#22304a; --text:#e6f0f6;
        --muted:#8ba0b8; --teal:#38d9c0; --blue:#4b8cff; --amber:#f2a03d; }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:13px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }
header { padding:18px 26px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
h1 { margin:0; font-size:18px; }
.sub { color:var(--muted); font-size:11.5px; font-family:ui-monospace,Menlo,monospace; margin-top:4px; }
.pill { font:600 11px ui-monospace,Menlo,monospace; color:var(--teal); background:rgba(56,217,192,.12);
        border:1px solid rgba(56,217,192,.35); padding:5px 11px; border-radius:20px; }
.controls { padding:14px 26px 0; display:flex; gap:8px; flex-wrap:wrap; }
button { background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:7px 11px; font-size:11.5px; cursor:pointer; }
button:hover { border-color:var(--teal); } button.on { color:var(--teal); border-color:rgba(56,217,192,.5); }
.flow { display:flex; align-items:stretch; gap:0; overflow-x:auto; padding:22px 26px 26px; }
.stage { flex:0 0 218px; background:linear-gradient(160deg,var(--card),var(--card2)); border:1px solid var(--border);
         border-radius:12px; padding:14px; cursor:pointer; transition:.15s; position:relative; }
.stage:hover { border-color:var(--teal); transform:translateY(-2px); }
.stage.sel { border-color:var(--amber); box-shadow:0 0 0 1px rgba(242,160,61,.35); }
.stage .num { font:700 11px ui-monospace,Menlo,monospace; color:var(--amber); letter-spacing:1px; }
.stage h3 { margin:7px 0 2px; font-size:13px; }
.stage .skill { font:11px ui-monospace,Menlo,monospace; color:var(--blue); word-break:break-word; }
.stage .metric { margin-top:11px; color:var(--teal); font:600 12px ui-monospace,Menlo,monospace; }
.stage .io { margin-top:8px; color:var(--muted); font-size:10.5px; }
.stage .vendor { margin-top:9px; border-top:1px solid var(--border); padding-top:8px; color:var(--muted); font-size:10.5px; }
.stage .vendor b { color:var(--text); font-weight:600; }
.arrow { flex:0 0 46px; display:flex; align-items:center; justify-content:center; position:relative; color:var(--teal); }
.arrow:before { content:''; position:absolute; left:2px; right:12px; height:2px;
  background:repeating-linear-gradient(90deg,var(--teal) 0 6px,transparent 6px 11px);
  animation:dash 1.1s linear infinite; }
.arrow:after { content:'▶'; position:absolute; right:1px; font-size:13px; }
@keyframes dash { to { background-position:11px 0; } }
.flow.paused .arrow:before { animation-play-state:paused; }
.panel { margin:0 26px 30px; background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px; }
.panel h2 { margin:0 0 4px; font-size:15px; }
.panel .sub2 { color:var(--muted); font-size:11.5px; margin-bottom:12px; }
.grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
pre { margin:0; background:#0a1220; border:1px solid var(--border); border-radius:9px; padding:12px;
      font:11px/1.5 ui-monospace,Menlo,monospace; color:#b8d4cf; white-space:pre-wrap; word-break:break-word; max-height:340px; overflow:auto; }
.kv { display:grid; grid-template-columns:auto 1fr; gap:6px 14px; font-size:12px; align-content:start; }
.kv .k { color:var(--muted); } .kv .v { font-family:ui-monospace,Menlo,monospace; }
.footer { color:var(--muted); font-size:11px; padding:0 26px 26px; }
@media (max-width:900px) { .grid { grid-template-columns:1fr; } }
</style>
</head>
<body>
<header><div><h1>Log analysis flow · 10 ordered stages</h1><div class="sub" id="meta"></div></div><div class="pill">FLOW MODE · not 3D</div></header>
<div class="controls">
  <button id="vendor" class="on">Vendor mapping</button>
  <button id="motion" class="on">Flow animation</button>
  <button id="reset">Select stage 1</button>
</div>
<div class="flow" id="flow"></div>
<div class="panel">
  <h2 id="p-title"></h2><div class="sub2" id="p-sub"></div>
  <div class="grid">
    <div><div class="kv" id="p-kv"></div><pre id="p-json" style="margin-top:12px"></pre></div>
    <div><div class="sub" style="margin-bottom:8px">Stage output (full)</div><pre id="p-output"></pre></div>
  </div>
</div>
<div class="footer" id="footer"></div>
<script id="payload" type="application/json">/*__DATA__*/</script>
<script>
const D=JSON.parse(document.getElementById('payload').textContent);
const flow=document.getElementById('flow');
let sel=0, showVendor=true;
function build(){
  flow.innerHTML='';
  D.stages.forEach((s,i)=>{
    const card=document.createElement('div'); card.className='stage'+(i===sel?' sel':'');
    card.innerHTML='<div class="num">STAGE '+s.order+' / 10</div><h3>'+s.title+'</h3>'+
      '<div class="skill">'+s.skill+'</div><div class="metric">'+s.highlight+'</div>'+
      '<div class="io">in: '+s.input+'<br>out: '+s.output+'</div>'+
      (showVendor?'<div class="vendor"><b>Datadog</b> '+s.vendor.datadog+'<br><b>Splunk</b> '+s.vendor.splunk+'</div>':'');
    card.onclick=()=>{sel=i;build();render();};
    flow.appendChild(card);
    if(i<D.stages.length-1){ const a=document.createElement('div'); a.className='arrow'; flow.appendChild(a); }
  });
}
function render(){
  const s=D.stages[sel];
  document.getElementById('p-title').textContent='Stage '+s.order+': '+s.title;
  document.getElementById('p-sub').textContent=s.skill+' · upstream: '+(sel?D.stages[sel-1].skill:'raw data')+
    ' · downstream: '+(sel<9?D.stages[sel+1].skill:'report / answer');
  document.getElementById('p-kv').innerHTML=[
    ['order',s.order],['skill',s.skill],['stage',s.stage],['highlight',s.highlight],
    ['input',s.input],['output',s.output],['datadog',s.vendor.datadog],['splunk',s.vendor.splunk]
  ].map(([k,v])=>'<div class="k">'+k+'</div><div class="v">'+v+'</div>').join('');
  document.getElementById('p-json').textContent=JSON.stringify(s,null,2);
  document.getElementById('p-output').textContent=JSON.stringify(D.outputs[s.stage],null,2);
}
document.getElementById('vendor').onclick=e=>{showVendor=!showVendor;e.target.classList.toggle('on',showVendor);build();};
document.getElementById('motion').onclick=e=>{const nowOn=e.target.classList.toggle('on');
  flow.classList.toggle('paused',!nowOn);};
document.getElementById('reset').onclick=()=>{sel=0;build();render();flow.scrollTo({left:0,behavior:'smooth'});};
document.getElementById('meta').textContent='source: '+D.source+' · generated '+D.generated_at+' · threshold '+D.threshold;
document.getElementById('footer').textContent='Cross-check: .workbuddy/skills/flow-manifest.json · engine sec_event_mcp/logflow.py · 10 skills installed in ~/.workbuddy/skills';
build(); render();
</script>
</body>
</html>
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Draw the ordered log-analysis flow")
    parser.add_argument("--input", default="results/logflow.json")
    parser.add_argument("--output", default="results/logflow_diagram.html")
    args = parser.parse_args()
    report = json.loads(Path(args.input).read_text(encoding="utf-8"))
    data = {"stages": report["outputs"]["flow_diagram"]["stages"],
            "outputs": report["outputs"], "source": report["source"],
            "generated_at": report["generated_at"], "threshold": report["threshold"],
            "mode": report["mode"]}
    payload = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(TEMPLATE.replace("/*__DATA__*/", payload), encoding="utf-8")
    print(f"flow stages: {len(data['stages'])} · mode: {data['mode']}")
    for stage in data["stages"]:
        print(f"  {stage['order']:2d}. {stage['skill']:<28} {stage['highlight']}")
    print(f"diagram: {out.resolve()}")


if __name__ == "__main__":
    main()
