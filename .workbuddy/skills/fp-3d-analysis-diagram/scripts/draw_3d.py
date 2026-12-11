#!/usr/bin/env python3
"""Render a standalone interactive 3D analysis diagram for a correlation ruling.

Reads the JSON produced by fp-correlation-analyst/scripts/correlate.py and writes a
self-contained HTML file (no CDN, no external libraries) with a canvas-based 3D
projection: drag to rotate, wheel to zoom, hover/click evidence nodes for detail.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path

TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>3D false-positive analysis</title>
<style>
:root { --bg:#070d18; --card:#0f192b; --border:#22304a; --text:#e6f0f6; --muted:#8ba0b8;
        --teal:#38d9c0; --amber:#f2a03d; --red:#ff6b78; --blue:#4b8cff; }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:13px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }
header { padding:18px 26px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
h1 { margin:0; font-size:18px; letter-spacing:.2px; }
.sub { color:var(--muted); font-size:12px; margin-top:4px; font-family:ui-monospace,Menlo,monospace; }
.pill { font:600 11px ui-monospace,Menlo,monospace; padding:5px 11px; border-radius:20px; border:1px solid var(--border); }
.pill.ruled { color:var(--teal); background:rgba(56,217,192,.12); border-color:rgba(56,217,192,.35); }
.pill.kept { color:var(--red); background:rgba(255,107,120,.12); border-color:rgba(255,107,120,.35); }
.layout { display:grid; grid-template-columns:minmax(0,1fr) 360px; gap:0; min-height:calc(100vh - 74px); }
.stage { position:relative; border-right:1px solid var(--border); overflow:hidden; }
canvas { display:block; width:100%; height:100%; cursor:grab; }
canvas.dragging { cursor:grabbing; }
.controls { position:absolute; left:16px; top:16px; display:flex; gap:8px; flex-wrap:wrap; }
button { background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:7px 11px; font-size:11.5px; cursor:pointer; }
button:hover { border-color:var(--teal); }
button.on { color:var(--teal); border-color:rgba(56,217,192,.5); }
.hint { position:absolute; left:16px; bottom:14px; color:var(--muted); font-size:11px; }
.tooltip { position:absolute; pointer-events:none; background:#0b1526; border:1px solid var(--border); border-radius:8px;
           padding:8px 10px; font-size:11.5px; max-width:270px; display:none; z-index:5; box-shadow:0 10px 26px rgba(0,0,0,.5); }
.side { padding:20px; overflow:auto; max-height:calc(100vh - 74px); }
.side h2 { font-size:13px; margin:0 0 10px; letter-spacing:.4px; text-transform:uppercase; color:var(--muted); }
.narrative { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:14px; font-size:12.5px; margin-bottom:18px; }
.gauge { height:9px; background:#152138; border-radius:6px; overflow:hidden; margin:8px 0 6px; }
.gauge i { display:block; height:100%; background:linear-gradient(90deg,var(--red),var(--amber),var(--teal)); }
.sig { margin-bottom:9px; }
.sig .row { display:flex; justify-content:space-between; gap:8px; font-size:12px; }
.sig .name { font-family:ui-monospace,Menlo,monospace; color:var(--text); }
.sig .w { font-family:ui-monospace,Menlo,monospace; }
.sig .bar { height:5px; background:#152138; border-radius:4px; margin-top:4px; }
.sig .bar i { display:block; height:100%; border-radius:4px; }
.sig .ev { color:var(--muted); font-size:11px; margin-top:3px; }
.detail { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:14px; margin-bottom:18px; font-size:12px; }
.detail pre { margin:6px 0 0; white-space:pre-wrap; word-break:break-word; color:var(--muted); font:11px/1.5 ui-monospace,Menlo,monospace; }
.legend { display:flex; gap:14px; flex-wrap:wrap; color:var(--muted); font-size:11px; margin-top:14px; }
.legend i { display:inline-block; width:9px; height:9px; border-radius:50%; margin-right:5px; }
.footer { color:var(--muted); font-size:11px; border-top:1px solid var(--border); padding-top:14px; margin-top:18px; }
@media (max-width:900px) { .layout { grid-template-columns:1fr; } .stage { height:60vh; border-right:0; } .side { max-height:none; } }
</style>
</head>
<body>
<header>
  <div><h1>3D correlation analysis · <span id="scenario"></span></h1><div class="sub" id="uid"></div></div>
  <div class="pill" id="verdict"></div>
</header>
<div class="layout">
  <div class="stage">
    <canvas id="scene"></canvas>
    <div class="controls">
      <button id="spin" class="on">Auto-rotate</button>
      <button id="layer-peers" class="on">Peers</button>
      <button id="layer-signals" class="on">Evidence</button>
      <button id="reset">Reset view</button>
    </div>
    <div class="hint">Drag to rotate · wheel to zoom · hover or click a node to inspect</div>
    <div class="tooltip" id="tooltip"></div>
  </div>
  <div class="side">
    <h2>Why plausibly ruled out</h2>
    <div class="narrative" id="narrative"></div>
    <h2>Evidence score</h2>
    <div class="gauge"><i id="gauge-fill"></i></div>
    <div class="sub" id="score"></div>
    <div style="margin:18px 0"></div>
    <h2>Signals (evidence nodes)</h2>
    <div id="signals"></div>
    <h2>Node detail</h2>
    <div class="detail" id="detail">Hover or click a node in the 3D scene.</div>
    <div class="legend">
      <span><i style="background:#38d9c0"></i>Benign evidence</span>
      <span><i style="background:#ff6b78"></i>Malicious evidence</span>
      <span><i style="background:#4b8cff"></i>Correlated alert</span>
      <span><i style="background:#f2a03d"></i>Focal alert</span>
    </div>
    <div class="footer" id="footer"></div>
  </div>
</div>
<script id="payload" type="application/json">/*__DATA__*/</script>
<script>
const D = JSON.parse(document.getElementById('payload').textContent);
const canvas = document.getElementById('scene'), ctx = canvas.getContext('2d');
const tip = document.getElementById('tooltip');
let W=0,H=0,yaw=0.62,pitch=-0.32,zoom=1,auto=true,drag=null,hover=null,pinned=null;
const layers = {peers:true, signals:true};
const COL = {focus:'#f2a03d', benign:'#38d9c0', malicious:'#ff6b78', peer:'#4b8cff', nearby:'#6c7f99'};

function resize(){ const r=canvas.getBoundingClientRect(); W=canvas.width=Math.max(320,r.width); H=canvas.height=Math.max(320,r.height); }
window.addEventListener('resize',resize); resize();

function rot(p){
  const cy=Math.cos(yaw),sy=Math.sin(yaw),cp=Math.cos(pitch),sp=Math.sin(pitch);
  const x=p.x*cy-p.z*sy, z0=p.x*sy+p.z*cy;
  return {x:x, y:p.y*cp-z0*sp, z:p.y*sp+z0*cp};
}
function proj(p){ const q=rot(p), f=5.5/(5.5+q.z), k=Math.min(W,H)/9*f*zoom;
  return {x:W/2+q.x*k, y:H/2-q.y*k, s:f*zoom, z:q.z}; }
function visible(n){ return n.kind==='focus' || (layers.signals && (n.kind==='benign'||n.kind==='malicious')) ||
  (layers.peers && (n.kind==='peer'||n.kind==='nearby')); }
function nodeRadius(n,s){ return (n.kind==='focus'?15:n.kind==='peer'?8:n.kind==='nearby'?5:7+Math.min(6,Math.abs(n.weight)*1.6))*s; }

function drawGrid(){
  ctx.lineWidth=1; ctx.strokeStyle='rgba(75,140,255,.10)';
  for(let i=-4;i<=4;i++){
    line({x:i,y:-2.2,z:-4},{x:i,y:-2.2,z:4}); line({x:-4,y:-2.2,z:i},{x:4,y:-2.2,z:i});
  }
  ctx.strokeStyle='rgba(139,160,184,.25)';
  line({x:-4,y:-2.2,z:0},{x:4,y:-2.2,z:0});
  ctx.fillStyle='rgba(139,160,184,.55)'; ctx.font='11px ui-monospace,Menlo,monospace';
  [['X · time',{x:4.3,y:-2.2,z:0}],['Y · evidence',{x:0,y:3.2,z:0}],['Z · source',{x:0,y:-2.2,z:4.3}]].forEach(([t,p])=>{
    const q=proj(p); ctx.fillText(t,q.x,q.y);
  });
}
function line(a,b){ const p=proj(a),q=proj(b); ctx.beginPath(); ctx.moveTo(p.x,p.y); ctx.lineTo(q.x,q.y); ctx.stroke(); }

function draw(){
  ctx.clearRect(0,0,W,H);
  const g=ctx.createRadialGradient(W/2,H/2,20,W/2,H/2,Math.max(W,H)*.75);
  g.addColorStop(0,'#0d1a2e'); g.addColorStop(1,'#070d18'); ctx.fillStyle=g; ctx.fillRect(0,0,W,H);
  drawGrid();
  const nodes=D.nodes.filter(visible);
  const P=new Map(nodes.map(n=>[n.id,proj(n)]));
  for(const e of D.edges){
    const a=D.nodeById[e.from], b=D.nodeById[e.to];
    if(!a||!b||!visible(a)||!visible(b)) continue;
    const p=P.get(e.from),q=P.get(e.to);
    ctx.setLineDash(e.kind==='peer'||e.kind==='nearby'?[5,5]:[]);
    ctx.lineWidth=Math.max(.6,(e.kind==='benign'||e.kind==='malicious')?Math.min(4,Math.abs(e.weight)*.8):1.1);
    ctx.strokeStyle=e.kind==='benign'?'rgba(56,217,192,.45)':e.kind==='malicious'?'rgba(255,107,120,.45)':
                    e.kind==='nearby'?'rgba(108,127,153,.3)':'rgba(75,140,255,.42)';
    ctx.beginPath(); ctx.moveTo(p.x,p.y); ctx.lineTo(q.x,q.y); ctx.stroke(); ctx.setLineDash([]);
  }
  const ordered=[...nodes].sort((a,b)=>P.get(b.id).z-P.get(a.id).z);
  for(const n of ordered){
    const p=P.get(n.id), r=nodeRadius(n,p.s), active=(hover===n.id||pinned===n.id), col=COL[n.kind];
    if(n.kind==='focus'){
      const glow=ctx.createRadialGradient(p.x,p.y,2,p.x,p.y,r*3.2);
      glow.addColorStop(0,'rgba(242,160,61,.45)'); glow.addColorStop(1,'rgba(242,160,61,0)');
      ctx.fillStyle=glow; ctx.beginPath(); ctx.arc(p.x,p.y,r*3.2,0,7); ctx.fill();
    }
    if(active){ ctx.strokeStyle=col; ctx.lineWidth=2; ctx.beginPath(); ctx.arc(p.x,p.y,r+7,0,7); ctx.stroke(); }
    ctx.fillStyle=col; ctx.beginPath(); ctx.arc(p.x,p.y,r,0,7); ctx.fill();
    ctx.fillStyle='rgba(7,13,24,.75)'; ctx.beginPath(); ctx.arc(p.x-r*.32,p.y-r*.32,r*.34,0,7); ctx.fill();
    if(n.kind==='focus'||active){ ctx.fillStyle='#dceaf5'; ctx.font=(active?'600 ':'')+'11px ui-monospace,Menlo,monospace';
      ctx.fillText(n.label,p.x+r+7,p.y+4); }
  }
  if(auto&&!drag) yaw+=.0022;
  requestAnimationFrame(draw);
}
function hit(x,y){
  let best=null,bd=1e9;
  for(const n of D.nodes.filter(visible)){ const p=proj(n),d=Math.hypot(p.x-x,p.y-y),r=nodeRadius(n,p.s)+6;
    if(d<r&&d<bd){best=n;bd=d;} }
  return best;
}
function describe(n){
  let h='<b style="color:'+COL[n.kind]+'">'+n.label+'</b><div style="color:#8ba0b8;margin-top:5px">'+(n.detail||'')+'</div>';
  if(n.weight!==undefined) h+='<div style="margin-top:5px;font-family:ui-monospace,Menlo,monospace">weight '+n.weight+'</div>';
  return h;
}
canvas.addEventListener('mousedown',e=>{drag={x:e.clientX,y:e.clientY,yaw:yaw,pitch:pitch};canvas.classList.add('dragging');});
window.addEventListener('mouseup',()=>{drag=null;canvas.classList.remove('dragging');});
canvas.addEventListener('mousemove',e=>{
  const r=canvas.getBoundingClientRect(),x=e.clientX-r.left,y=e.clientY-r.top;
  if(drag){ yaw=drag.yaw+(e.clientX-drag.x)*.007; pitch=Math.max(-1.3,Math.min(1.3,drag.pitch+(e.clientY-drag.y)*.005)); tip.style.display='none'; return; }
  const n=hit(x,y); hover=n?n.id:null;
  if(n){ tip.innerHTML=describe(n); tip.style.display='block';
    tip.style.left=Math.min(W-290,x+16)+'px'; tip.style.top=Math.min(H-110,y+14)+'px';
    document.getElementById('detail').innerHTML=describe(n); }
  else { tip.style.display='none'; if(pinned===null) document.getElementById('detail').innerHTML='Hover or click a node in the 3D scene.'; }
});
canvas.addEventListener('click',e=>{ const r=canvas.getBoundingClientRect(); const n=hit(e.clientX-r.left,e.clientY-r.top);
  pinned=n?n.id:null; document.getElementById('detail').innerHTML=n?describe(n):'Hover or click a node in the 3D scene.'; });
canvas.addEventListener('wheel',e=>{ e.preventDefault(); zoom=Math.max(.45,Math.min(2.4,zoom*(e.deltaY>0?.9:1.1))); },{passive:false});
function toggle(id,key){ const b=document.getElementById(id); b.onclick=()=>{layers[key]=!layers[key];b.classList.toggle('on',layers[key]);}; }
toggle('layer-peers','peers'); toggle('layer-signals','signals');
document.getElementById('spin').onclick=e=>{auto=!auto;e.target.classList.toggle('on',auto);};
document.getElementById('reset').onclick=()=>{yaw=.62;pitch=-.32;zoom=1;pinned=null;};

document.getElementById('scenario').textContent=D.focus.scenario;
document.getElementById('uid').textContent=D.focus.uid+' · '+D.focus.connector+' · '+D.focus.action+'/'+D.focus.technique;
const v=document.getElementById('verdict'); v.textContent=D.focus.prediction==='false_positive'?'PLAUSIBLY RULED OUT':'KEPT AS SUSPICIOUS';
v.className='pill '+(D.focus.prediction==='false_positive'?'ruled':'kept');
document.getElementById('narrative').textContent=D.focus.rationale;
document.getElementById('score').textContent='score '+D.focus.score+' vs threshold '+D.threshold+' · confidence '+D.focus.confidence;
document.getElementById('gauge-fill').style.width=Math.max(2,Math.min(100,(D.focus.score+4)/(D.threshold*2+8)*100))+'%';
document.getElementById('signals').innerHTML=D.focus.signals.map(s=>{
  const c=s.direction==='benign'?'#38d9c0':'#ff6b78';
  return '<div class="sig"><div class="row"><span class="name">'+s.name+'</span><span class="w" style="color:'+c+'">'+(s.weight>0?'+':'')+s.weight+'</span></div>'+
    '<div class="bar"><i style="width:'+Math.min(100,Math.abs(s.weight)/4*100)+'%;background:'+c+'"></i></div>'+
    '<div class="ev">'+s.evidence+'</div></div>';
}).join('');
document.getElementById('footer').textContent='Generated '+D.generated_at+' · '+D.nodes.length+' nodes / '+D.edges.length+' edges · '+D.correlated+' correlated peers · source: '+D.source;
draw();
</script>
</body>
</html>
"""


def jitter(text: str) -> float:
    return (int(hashlib.sha256(text.encode()).hexdigest()[:6], 16) % 1000) / 1000 - 0.5


def build(report: dict, uid: str | None) -> dict:
    rulings = report["rulings"]
    by_uid = {r["uid"]: r for r in rulings}
    if uid:
        if uid not in by_uid:
            raise SystemExit(f"uid not found: {uid}")
        focus = by_uid[uid]
    else:
        candidates = [r for r in rulings if r["prediction"] == "false_positive"]
        focus = max(candidates or rulings, key=lambda r: (r["confidence"], r["score"]))
    nodes = [{"id": "focus", "kind": "focus", "label": "Focal alert",
              "x": 0.0, "y": 0.0, "z": 0.0,
              "detail": f"{focus['scenario']} · {focus['action']}/{focus['technique']} · {focus['message'][:140]}"}]
    edges = []
    signals = focus["signals"]
    for i, sig in enumerate(signals):
        angle = 2 * math.pi * i / max(1, len(signals))
        kind = sig["direction"]
        node = {"id": f"sig-{i}", "kind": kind, "label": sig["name"],
                "x": round(3.3 * math.cos(angle), 3),
                "y": round((1 if kind == "benign" else -1) * (1.0 + abs(sig["weight"]) * 0.45), 3),
                "z": round(3.3 * math.sin(angle), 3),
                "weight": sig["weight"], "detail": sig["evidence"]}
        nodes.append(node)
        edges.append({"from": "focus", "to": node["id"], "kind": kind, "weight": sig["weight"]})
    connector_z = {"elastic": -1.8, "splunk": 0.0, "wazuh": 1.8}
    for i, peer_uid in enumerate(focus["correlated_uids"]):
        peer = by_uid.get(peer_uid)
        if not peer:
            continue
        nodes.append({"id": f"peer-{i}", "kind": "peer", "label": peer["scenario"][:22],
                      "x": round(2.0 * math.cos(2 * math.pi * i / 10) + jitter(peer_uid), 3),
                      "y": round(1.5 + 0.6 * (i % 3), 3),
                      "z": connector_z.get(peer["connector"], 0.0),
                      "detail": f"{peer['uid']} · {peer['connector']} · {peer['benign_reason'] or 'no explicit context'}"})
        edges.append({"from": "focus", "to": f"peer-{i}", "kind": "peer", "weight": 1.0})
    for i, peer_uid in enumerate(focus["nearby_uids"][:6]):
        peer = by_uid.get(peer_uid)
        if not peer or peer_uid in focus["correlated_uids"]:
            continue
        nodes.append({"id": f"near-{i}", "kind": "nearby", "label": peer["scenario"][:18],
                      "x": round(-3.4 + i * 1.1, 3), "y": -1.5,
                      "z": connector_z.get(peer["connector"], 0.0),
                      "detail": f"entity peer · {peer['uid']} · src {peer['src_ip']}"})
        edges.append({"from": "focus", "to": f"near-{i}", "kind": "nearby", "weight": 0.5})
    return {"focus": focus, "threshold": report["threshold"], "nodes": nodes, "edges": edges,
            "nodeById": {n["id"]: n for n in nodes},
            "generated_at": report["generated_at"], "source": report.get("source", "unknown"),
            "correlated": len(focus["correlated_uids"])}


def main() -> None:
    parser = argparse.ArgumentParser(description="Draw a 3D false-positive analysis diagram")
    parser.add_argument("--input", default="results/fp_correlation.json")
    parser.add_argument("--uid", help="focus on a specific event uid (default: strongest ruling)")
    parser.add_argument("--output", default="results/fp_3d_analysis.html")
    args = parser.parse_args()
    report = json.loads(Path(args.input).read_text(encoding="utf-8"))
    data = build(report, args.uid)
    payload = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c").replace("</", "<\\/")
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(TEMPLATE.replace("/*__DATA__*/", payload), encoding="utf-8")
    print(f"focus: {data['focus']['uid']} · {data['focus']['prediction']} · score {data['focus']['score']}")
    print(f"nodes: {len(data['nodes'])}, edges: {len(data['edges'])}, correlated peers: {data['correlated']}")
    print(f"diagram: {out.resolve()}")


if __name__ == "__main__":
    main()
