"""Self-contained, animated HTML reports for every sec-event-mcp skill.

Server-rendered diagrams (no CDN, no external assets, no embedded credentials).
JavaScript only powers the visual effects and the click-to-inspect panel, so all
content stays readable in a text-only extractor.
"""
from __future__ import annotations

import html
import json
import math
import zlib
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"

CSS = r"""
:root{--bg:#050a14;--panel:#0c1626;--panel2:#111f34;--line:#21324b;--txt:#e8f2fb;--muted:#8ba3bd;
--cyan:#38e8d0;--blue:#5b93ff;--violet:#a77bff;--amber:#ffb454;--red:#ff6b81;--green:#5ce6a5}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--txt);font:13px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;overflow-x:hidden}
body:before{content:"";position:fixed;inset:-30%;z-index:-2;background:
 radial-gradient(38% 34% at 18% 20%,rgba(56,232,208,.20),transparent 70%),
 radial-gradient(36% 32% at 82% 12%,rgba(91,147,255,.22),transparent 70%),
 radial-gradient(40% 40% at 62% 88%,rgba(167,123,255,.18),transparent 70%);
 animation:aurora 22s ease-in-out infinite alternate;filter:blur(20px)}
body:after{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;
 background-image:linear-gradient(rgba(91,147,255,.045) 1px,transparent 1px),linear-gradient(90deg,rgba(91,147,255,.045) 1px,transparent 1px);
 background-size:44px 44px;mask-image:linear-gradient(#000,transparent 85%)}
@keyframes aurora{0%{transform:translate(-2%,-1%) scale(1)}50%{transform:translate(3%,2%) scale(1.08)}100%{transform:translate(-1%,3%) scale(1.02)}}
a{color:var(--cyan);text-decoration:none}a:hover{text-decoration:underline}
header.top{position:relative;padding:26px 34px 20px;border-bottom:1px solid var(--line);background:linear-gradient(180deg,rgba(12,22,38,.92),rgba(5,10,20,.35))}
header.top:after{content:"";position:absolute;left:0;right:0;bottom:-1px;height:1px;background:linear-gradient(90deg,transparent,var(--cyan),var(--violet),transparent);opacity:.85}
h1{margin:0;font-size:24px;letter-spacing:.3px;background:linear-gradient(92deg,#fff,var(--cyan) 45%,var(--blue) 78%,var(--violet));
 -webkit-background-clip:text;background-clip:text;color:transparent;background-size:220% auto;animation:shine 9s linear infinite}
@keyframes shine{to{background-position:220% center}}
.sub{color:var(--muted);font:11.5px/1.6 ui-monospace,Menlo,monospace;margin-top:6px;word-break:break-word}
.badges{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}
.pill{font:600 11px ui-monospace,Menlo,monospace;padding:5px 11px;border-radius:99px;border:1px solid rgba(56,232,208,.4);
 color:var(--cyan);background:rgba(56,232,208,.09);letter-spacing:.4px}
.pill.b{border-color:rgba(91,147,255,.45);color:#9dbfff;background:rgba(91,147,255,.1)}
.pill.v{border-color:rgba(167,123,255,.45);color:#cbb0ff;background:rgba(167,123,255,.1)}
.pill.a{border-color:rgba(255,180,84,.45);color:var(--amber);background:rgba(255,180,84,.1)}
.bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;padding:14px 34px;border-bottom:1px solid var(--line)}
button,.chip{background:var(--panel);color:var(--txt);border:1px solid var(--line);border-radius:9px;padding:7px 12px;
 font-size:11.5px;cursor:pointer;transition:.18s;font-family:ui-monospace,Menlo,monospace}
button:hover,.chip:hover{border-color:var(--cyan);color:var(--cyan);transform:translateY(-1px);box-shadow:0 6px 18px rgba(56,232,208,.12)}
button.on{color:var(--cyan);border-color:rgba(56,232,208,.55)}
.chip{padding:5px 10px;font-size:10.5px;color:var(--muted)}
main{max-width:1440px;margin:0 auto;padding:24px 34px 60px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(168px,1fr));gap:14px;margin-bottom:22px}
.kpi{position:relative;overflow:hidden;padding:16px 18px;border:1px solid var(--line);border-radius:14px;
 background:linear-gradient(150deg,var(--panel),var(--panel2));box-shadow:0 10px 30px rgba(0,0,0,.28)}
.kpi:before{content:"";position:absolute;inset:0;background:linear-gradient(115deg,transparent 30%,rgba(56,232,208,.14) 50%,transparent 70%);
 transform:translateX(-120%);animation:sweep 5s ease-in-out infinite}
@keyframes sweep{0%,60%{transform:translateX(-120%)}100%{transform:translateX(120%)}}
.kpi .n{font:700 27px/1.2 ui-monospace,Menlo,monospace;color:var(--cyan);text-shadow:0 0 18px rgba(56,232,208,.45)}
.kpi .l{color:var(--muted);font-size:11px;margin-top:6px;text-transform:uppercase;letter-spacing:.8px}
.kpi .d{color:#b9cde2;font-size:11px;margin-top:8px}
section.panel{margin:0 0 22px;border:1px solid var(--line);border-radius:16px;padding:20px 22px;
 background:linear-gradient(165deg,rgba(12,22,38,.94),rgba(9,17,30,.85));box-shadow:0 14px 40px rgba(0,0,0,.3)}
section.panel h2{margin:0;font-size:15px;letter-spacing:.3px;display:flex;align-items:center;gap:10px}
section.panel h2:before{content:"";width:4px;height:16px;border-radius:4px;background:linear-gradient(var(--cyan),var(--blue));box-shadow:0 0 12px rgba(56,232,208,.7)}
.hint{color:var(--muted);font-size:11.5px;margin:5px 0 16px}
.flow{display:flex;align-items:stretch;gap:0;overflow-x:auto;padding:8px 2px 14px}
.node{position:relative;flex:0 0 190px;padding:13px;border:1px solid var(--line);border-radius:12px;
 background:linear-gradient(160deg,var(--panel),var(--panel2));cursor:pointer;transition:.18s}
.node:hover{border-color:var(--cyan);transform:translateY(-3px);box-shadow:0 10px 26px rgba(56,232,208,.14)}
.node .num{font:700 10px ui-monospace,Menlo,monospace;color:var(--amber);letter-spacing:1.5px}
.node .t{font-size:12.5px;font-weight:600;margin:7px 0 3px}
.node .m{font:11px ui-monospace,Menlo,monospace;color:var(--cyan);word-break:break-word}
.node .d{font-size:10.5px;color:var(--muted);margin-top:7px}
.arrow{flex:0 0 40px;display:flex;align-items:center;justify-content:center;position:relative;color:var(--cyan)}
.arrow:before{content:"";position:absolute;left:1px;right:11px;height:2px;
 background:repeating-linear-gradient(90deg,var(--cyan) 0 6px,transparent 6px 11px);animation:dash 1s linear infinite}
.arrow:after{content:"\25B6";position:absolute;right:0;font-size:12px}
@keyframes dash{to{background-position:11px 0}}
.bars{display:grid;gap:9px}
.barrow{display:grid;grid-template-columns:minmax(120px,240px) 1fr auto;gap:12px;align-items:center;font-size:11.5px}
.barrow .lab{color:#c6d8ea;font-family:ui-monospace,Menlo,monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.track{height:11px;border-radius:8px;background:#0a1424;border:1px solid var(--line);overflow:hidden}
.fill{height:100%;width:var(--w);border-radius:8px;background:linear-gradient(90deg,var(--blue),var(--cyan));
 box-shadow:0 0 14px rgba(56,232,208,.5);animation:grow 1.1s cubic-bezier(.2,.8,.2,1) both}
.fill.v{background:linear-gradient(90deg,var(--violet),var(--blue))}.fill.a{background:linear-gradient(90deg,var(--amber),var(--red))}
@keyframes grow{from{width:0}}
.barrow .val{font:600 11px ui-monospace,Menlo,monospace;color:var(--cyan);min-width:54px;text-align:right}
.hm{display:grid;gap:4px;overflow-x:auto;padding:4px 0}
.hmrow{display:grid;gap:4px;align-items:center}
.hmcell{height:26px;border-radius:5px;display:flex;align-items:center;justify-content:center;
 font:600 10px ui-monospace,Menlo,monospace;color:#06101c;border:1px solid rgba(255,255,255,.06);transition:.15s}
.hmcell:hover{transform:scale(1.12);z-index:2;box-shadow:0 0 14px rgba(56,232,208,.6)}
.hmlab{font:10.5px ui-monospace,Menlo,monospace;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.legend{display:flex;gap:10px;align-items:center;color:var(--muted);font-size:10.5px;margin-top:10px;flex-wrap:wrap}
.legend i{display:inline-block;width:34px;height:9px;border-radius:5px}
.matrix{display:grid;grid-template-columns:repeat(auto-fit,minmax(168px,1fr));gap:10px}
.mcol{border:1px solid var(--line);border-radius:11px;padding:11px;background:rgba(8,16,28,.6)}
.mcol h3{margin:0 0 9px;font-size:11px;color:var(--blue);letter-spacing:.5px;text-transform:uppercase}
.chiplet{display:flex;justify-content:space-between;gap:6px;padding:6px 8px;margin-bottom:6px;border-radius:7px;
 font:10.5px ui-monospace,Menlo,monospace;background:rgba(91,147,255,.09);border:1px solid rgba(91,147,255,.18);cursor:pointer}
.chiplet:hover{border-color:var(--cyan)}
.chiplet b{color:var(--cyan)}
.chiplet.crit{background:rgba(255,107,129,.11);border-color:rgba(255,107,129,.3)}.chiplet.crit b{color:var(--red)}
svg.diagram{width:100%;height:auto;display:block;border-radius:12px;background:radial-gradient(circle at 50% 40%,rgba(91,147,255,.07),transparent 70%)}
.edge{fill:none;stroke:#38e8d0;stroke:url(#eg);stroke-width:1.6;stroke-dasharray:6 5;animation:dashsvg 1.4s linear infinite;opacity:.75}
@keyframes dashsvg{to{stroke-dashoffset:-22}}
.gnode{cursor:pointer;transition:.18s}.gnode:hover{filter:brightness(1.4)}
.gnode circle{stroke:rgba(255,255,255,.35);stroke-width:1.2}
.gnode text{font:10px ui-monospace,Menlo,monospace;fill:#dceaf8;text-anchor:middle}
.gnode .glab{font-size:9px;fill:#9db7d1}
.tl{position:relative;padding-left:22px}
.tl:before{content:"";position:absolute;left:5px;top:6px;bottom:6px;width:2px;background:linear-gradient(var(--cyan),var(--violet),transparent)}
.tli{position:relative;padding:0 0 15px 12px}
.tli:before{content:"";position:absolute;left:-21px;top:6px;width:10px;height:10px;border-radius:50%;background:var(--cyan);box-shadow:0 0 14px var(--cyan)}
.tli .t{font:600 11px ui-monospace,Menlo,monospace;color:var(--amber)}
.tli .h{font-size:12.5px;font-weight:600;margin:3px 0}
.tli .b{color:var(--muted);font-size:11.5px}
table{border-collapse:collapse;width:100%;font-size:11.5px}
th{text-align:left;color:var(--muted);font:600 10.5px ui-monospace,Menlo,monospace;text-transform:uppercase;letter-spacing:.6px;
 padding:9px 10px;border-bottom:1px solid var(--line)}
td{padding:9px 10px;border-bottom:1px solid rgba(33,50,75,.55);vertical-align:top;color:#cfe0ef}
tr:hover td{background:rgba(56,232,208,.05)}
td.mono,th.mono{font-family:ui-monospace,Menlo,monospace;word-break:break-word}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:12px}
.card{border:1px solid var(--line);border-radius:12px;padding:13px;background:rgba(10,19,33,.7);cursor:pointer;transition:.18s;
 display:block;color:var(--txt);text-decoration:none}
.card:hover,a.card:hover{border-color:var(--cyan);transform:translateY(-3px);box-shadow:0 10px 26px rgba(56,232,208,.12);text-decoration:none}
.card .t{font-size:12.5px;font-weight:600}.card .m{font:10.5px ui-monospace,Menlo,monospace;color:var(--blue);margin:5px 0}
.card .b{font-size:11.5px;color:var(--muted)}
.tag{display:inline-block;font:600 10px ui-monospace,Menlo,monospace;padding:3px 8px;border-radius:99px;margin-top:9px;
 color:var(--cyan);background:rgba(56,232,208,.1);border:1px solid rgba(56,232,208,.3)}
.tag.red{color:var(--red);background:rgba(255,107,129,.1);border-color:rgba(255,107,129,.3)}
.tag.amber{color:var(--amber);background:rgba(255,180,84,.1);border-color:rgba(255,180,84,.3)}
.tag.violet{color:#cbb0ff;background:rgba(167,123,255,.1);border-color:rgba(167,123,255,.3)}
.card.ref{border-color:rgba(167,123,255,.28);background:linear-gradient(155deg,rgba(24,20,46,.72),rgba(10,19,33,.72))}
.card.ref:hover{border-color:var(--violet);box-shadow:0 10px 26px rgba(167,123,255,.16)}
.card.ref .ext{color:var(--violet);font-size:11px}
pre{background:#070f1d;border:1px solid var(--line);border-radius:10px;padding:13px;max-height:360px;overflow:auto;
 font:11px/1.55 ui-monospace,Menlo,monospace;color:#a9d6cd;white-space:pre-wrap;word-break:break-word}
.note{border-left:3px solid var(--cyan);background:rgba(56,232,208,.07);padding:11px 14px;border-radius:0 9px 9px 0;color:#c7dcec;font-size:11.5px}
.note.warn{border-color:var(--amber);background:rgba(255,180,84,.08)}
.note.red{border-color:var(--red);background:rgba(255,107,129,.08)}
.checks{display:grid;gap:9px}
.check{display:flex;gap:11px;align-items:flex-start;padding:10px 12px;border:1px solid var(--line);border-radius:10px;background:rgba(10,19,33,.6)}
.check i{font-style:normal;font:700 11px ui-monospace,Menlo,monospace;color:var(--green);min-width:52px}
.check.warn i{color:var(--amber)}.check.red i{color:var(--red)}
.check span{font-size:11.5px;color:#c7dcec}
.donutwrap,.radarwrap{display:flex;gap:22px;align-items:center;flex-wrap:wrap}
.dlegend{display:grid;gap:7px;font:11px ui-monospace,Menlo,monospace;color:#c6d8ea}
.dlegend i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:7px}
.inspector{position:fixed;top:0;right:0;width:min(480px,94vw);height:100%;z-index:20;transform:translateX(105%);
 transition:.25s;background:rgba(6,13,24,.97);border-left:1px solid var(--cyan);box-shadow:-20px 0 60px rgba(0,0,0,.6);padding:20px;overflow:auto}
.inspector.open{transform:translateX(0)}
.inspector h3{margin:0 0 12px;font-size:14px;color:var(--cyan)}
footer{color:var(--muted);font:11px ui-monospace,Menlo,monospace;text-align:center;padding:20px;border-top:1px solid var(--line)}
.reveal{animation:rise .55s ease both}@keyframes rise{from{opacity:0;transform:translateY(12px)}}
body.no-motion *,body.no-motion *:before,body.no-motion *:after{animation:none!important;transition:none!important}
body.focus:before,body.focus:after,body.focus .kpi:before{display:none}
body.focus h1{background:none;color:#e8f2fb;-webkit-text-fill-color:#e8f2fb;animation:none}
body.focus section[data-kind="detail"]{display:none}
body.focus .panel{box-shadow:none}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
@media (max-width:820px){header.top,.bar{padding-left:18px;padding-right:18px}main{padding:20px 18px 50px}}
"""

JS = r"""
const $=(s,r=document)=>r.querySelector(s), $$=(s,r=document)=>[...r.querySelectorAll(s)];
const body=document.body;
$('#motion').onclick=()=>{body.classList.toggle('no-motion');$('#motion').classList.toggle('on',!body.classList.contains('no-motion'));
 $('#motion').textContent=body.classList.contains('no-motion')?'Enable effects':'Effects on';};
if(matchMedia('(prefers-reduced-motion: reduce)').matches){body.classList.add('no-motion');$('#motion').classList.remove('on');$('#motion').textContent='Enable effects';}
const counter=(el)=>{const t=el.textContent.trim(),m=t.match(/^([^0-9]*)([0-9.,]+)(.*)$/);if(!m)return;
 const v=parseFloat(m[2].replace(/,/g,'')),d=(m[2].split('.')[1]||'').length;let s=null;
 const step=(ts)=>{if(!s)s=ts;const p=Math.min(1,(ts-s)/850),e=1-Math.pow(1-p,3);
  el.textContent=m[1]+(v*e).toFixed(d)+m[3];if(p<1)requestAnimationFrame(step);};requestAnimationFrame(step);};
if(!body.classList.contains('no-motion')){const io=new IntersectionObserver(es=>es.forEach(e=>{if(e.isIntersecting){counter(e.target);io.unobserve(e.target);}}));
 $$('.kpi .n').forEach(el=>io.observe(el));}
const ins=$('#inspector'),ib=$('#ibody'),it=$('#ititle');
const show=(title,obj)=>{it.textContent=title;ib.textContent=typeof obj==='string'?obj:JSON.stringify(obj,null,2);ins.classList.add('open');};
$$('[data-inspect]').forEach(el=>el.addEventListener('click',()=>{
 let raw=el.getAttribute('data-inspect');try{raw=JSON.parse(raw)}catch(e){}
 show(el.getAttribute('data-title')||el.textContent.trim().slice(0,70),raw);}));
$('#close').onclick=()=>ins.classList.remove('open');
document.addEventListener('keydown',e=>{if(e.key==='Escape')ins.classList.remove('open')});
$('#copy').onclick=()=>{navigator.clipboard.writeText(ib.textContent).then(()=>{$('#copy').textContent='Copied';setTimeout(()=>$('#copy').textContent='Copy JSON',1200)})};
$$('.gnode').forEach(n=>n.addEventListener('click',()=>{
 const id=n.getAttribute('data-node');$$('.edge').forEach(e=>e.style.opacity=(e.getAttribute('data-node')===id||!id)?'1':'.12');}));
$('#reset').onclick=()=>{$$('.edge').forEach(e=>e.style.opacity='.75');ins.classList.remove('open')};
const replay=()=>{const off=body.classList.contains('no-motion');if(off)body.classList.remove('no-motion');
 $$('.reveal,.edge,.fill,.arrow,.node,.kpi,.sig').forEach(el=>{el.style.animation='none';void el.offsetWidth;el.style.animation=''});
 $$('.kpi .n').forEach(counter);$$('.edge').forEach(e=>e.style.opacity='.75');ins.classList.remove('open');
 if(off)body.classList.add('no-motion');};
if($('#replay'))$('#replay').onclick=replay;
if($('#focus'))$('#focus').onclick=()=>{const on=body.classList.toggle('focus');$('#focus').classList.toggle('on',on);
 $('#focus').textContent=on?'Show details':'Focus diagrams';};
"""


# Each report gets its own visual identity: one signature animation, one accent
# hue and a distinct header/panel geometry instead of a single standard template.
SIGNATURE_ORDER = ["radar", "linkage", "sankey", "heatmap", "timeline"]
SIGNATURE_LABELS = {"radar": "RADAR SWEEP", "linkage": "LINK ORBIT", "sankey": "RIBBON SHIMMER",
                    "heatmap": "MATRIX PULSE", "timeline": "TIME CASCADE"}
SKILL_SIGNATURES = {"diagram-radar": "radar", "diagram-linkage": "linkage", "diagram-sankey": "sankey",
                    "diagram-heatmap": "heatmap", "diagram-timeline": "timeline",
                    "fp-3d-analysis-diagram": "radar", "fp-correlation-analyst": "linkage",
                    "cls-ui-telemetry": "sankey", "fp-triage-workflow": "timeline"}

THEME_CSS = r"""<style>
:root{--accent:@accent@;--accent2:@accent2@}
body:before{background:
 radial-gradient(38% 34% at @x@% 20%,@glow@,transparent 70%),
 radial-gradient(36% 32% at @y@% 12%,@glow2@,transparent 70%),
 radial-gradient(40% 40% at @z@% 88%,@glow@,transparent 70%)}
body:after{background-image:linear-gradient(@grid@ 1px,transparent 1px),linear-gradient(90deg,@grid@ 1px,transparent 1px);
 background-size:@gridsize@px @gridsize@px}
header.top{padding:@pad@px 34px 20px}
header.top:after{background:linear-gradient(90deg,transparent,var(--accent),var(--accent2),transparent)}
h1{font-size:@h1@px;letter-spacing:@ls@px;
 background:linear-gradient(@angle@deg,#fff,var(--accent) 45%,var(--accent2) 78%,var(--accent));
 -webkit-background-clip:text;background-clip:text;color:transparent;background-size:220% auto;
 animation:shine 9s linear infinite}
.pill{border-color:@line@;color:var(--accent);background:@glow@}
button:hover,.chip:hover{border-color:var(--accent);color:var(--accent);box-shadow:0 6px 18px @glow@}
button.on{color:var(--accent);border-color:var(--accent)}
.kpis{grid-template-columns:repeat(auto-fit,minmax(@kpi@px,1fr))}
.kpi:before{background:linear-gradient(115deg,transparent 30%,@glow@ 50%,transparent 70%)}
.kpi .n{color:var(--accent);text-shadow:0 0 18px @glow@}
section.panel{border-radius:@radius@px;border-color:@line@}
section.panel h2:before{background:linear-gradient(var(--accent),var(--accent2));box-shadow:0 0 12px @glow@}
.fill{background:linear-gradient(90deg,var(--accent2),var(--accent));box-shadow:0 0 14px @glow@}
.arrow:before{background:repeating-linear-gradient(90deg,var(--accent) 0 6px,transparent 6px 11px)}
.arrow{color:var(--accent)}
.tag,.barrow .val,a{color:var(--accent)}
.inspector{border-left-color:var(--accent)}
.tli:before{background:var(--accent);box-shadow:0 0 14px var(--accent)}
.sig{position:absolute;right:26px;top:18px;width:104px;height:104px;pointer-events:none;opacity:.85;border-radius:50%}
.sig:after{content:"";position:absolute}
body[data-signature="radar"] .sig{border:1px solid @line@;
 background:repeating-radial-gradient(circle,transparent 0 15px,@grid@ 15px 16px)}
body[data-signature="radar"] .sig:after{inset:0;border-radius:50%;
 background:conic-gradient(from 0deg,@glow@,transparent 32%);animation:sig-sweep 3.4s linear infinite}
@keyframes sig-sweep{to{transform:rotate(360deg)}}
body[data-signature="linkage"] .sig{border:1px dashed var(--accent);animation:sig-orbit 9s linear infinite}
body[data-signature="linkage"] .sig:after{left:48px;top:-6px;width:9px;height:9px;border-radius:50%;
 background:var(--accent);box-shadow:0 0 14px var(--accent),-44px 52px 0 var(--accent2),44px 52px 0 var(--accent)}
@keyframes sig-orbit{to{transform:rotate(360deg)}}
body[data-signature="sankey"] .sig{border-radius:12px;border:1px solid @line@;
 background:linear-gradient(110deg,transparent 20%,@glow@ 42%,var(--accent2) 50%,@glow@ 58%,transparent 80%);
 background-size:250% 100%;animation:sig-ribbon 4.5s linear infinite}
@keyframes sig-ribbon{to{background-position:-250% 0}}
body[data-signature="heatmap"] .sig{border-radius:10px;border:1px solid @line@;
 background-image:repeating-linear-gradient(0deg,@glow@ 0 1px,transparent 1px 18px),
 repeating-linear-gradient(90deg,@glow@ 0 1px,transparent 1px 18px);animation:sig-pulse 3.2s ease-in-out infinite alternate}
@keyframes sig-pulse{from{opacity:.3;filter:hue-rotate(0deg)}to{opacity:.95;filter:hue-rotate(35deg)}}
body[data-signature="timeline"] .sig{border-radius:10px;
 background:repeating-linear-gradient(90deg,var(--accent) 0 6px,transparent 6px 14px);
 mask-image:linear-gradient(#000,transparent);transform-origin:bottom;
 animation:sig-cascade 3.6s ease-in-out infinite alternate}
@keyframes sig-cascade{from{transform:scaleY(.35)}to{transform:scaleY(1)}}
</style>"""


def theme_for(skill: str, theme: str = "") -> tuple[str, str, str]:
    """Return (signature, badge label, injected CSS) with a unique hue per report."""
    seed = zlib.crc32((skill or "report").encode("utf-8"))
    signature = theme if theme in SIGNATURE_ORDER else SKILL_SIGNATURES.get(skill)
    if signature not in SIGNATURE_ORDER:
        signature = SIGNATURE_ORDER[(seed >> 3) % len(SIGNATURE_ORDER)]
    hue = seed % 360
    accent, accent2 = f"hsl({hue} 85% 68%)", f"hsl({(hue + 52) % 360} 82% 70%)"
    glow, glow2 = f"hsla({hue} 90% 62% / .20)", f"hsla({(hue + 52) % 360} 90% 62% / .18)"
    css = THEME_CSS
    for key, value in {
        "@accent@": accent, "@accent2@": accent2, "@glow@": glow, "@glow2@": glow2,
        "@grid@": f"hsla({hue} 80% 65% / .07)", "@line@": f"hsla({hue} 70% 62% / .42)",
        "@x@": str(12 + seed % 24), "@y@": str(62 + (seed >> 5) % 24),
        "@z@": str(38 + (seed >> 9) % 30), "@gridsize@": str(34 + (seed >> 2) % 6 * 4),
        "@pad@": str(22 + (seed >> 6) % 3 * 6), "@h1@": str(22 + (seed >> 4) % 4 * 2),
        "@ls@": f"{(seed >> 7) % 5 / 10:.1f}", "@angle@": str(84 + (seed >> 8) % 5 * 4),
        "@kpi@": str(156 + (seed >> 10) % 5 * 8), "@radius@": str(12 + (seed >> 11) % 4 * 2),
    }.items():
        css = css.replace(key, value)
    return signature, SIGNATURE_LABELS[signature], css


def esc(value) -> str:
    return html.escape(str(value), quote=True)


def num(value) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return f"{value:,.2f}".rstrip("0").rstrip(".") if abs(value) < 1e6 else f"{value:,.0f}"
    if isinstance(value, int):
        return f"{value:,}"
    return esc(value)


def _payload(value) -> str:
    return json.dumps(value, ensure_ascii=False, default=str).replace("</", "<\\/")


def _inspect(value, title: str) -> str:
    return f' data-inspect="{esc(_payload(value))}" data-title="{esc(title)}" title="Click to inspect"'


class Report:
    """Compose one animated HTML report from typed diagram/chart sections."""

    def __init__(self, slug: str, title: str, subtitle: str, *, skill: str = "", stage: str | int = "",
                 badges: list[tuple[str, str]] | None = None, kpis: list[tuple[str, str, str]] | None = None,
                 payload: dict | None = None, siblings: list[dict] | None = None, theme: str = ""):
        self.theme = theme
        self.slug = slug
        self.title = title
        self.subtitle = subtitle
        self.skill = skill
        self.stage = stage
        self.badges = badges or []
        self.kpis = kpis or []
        self.payload = payload or {}
        self.siblings = siblings or []
        self.sections: list[str] = []
        self.generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    def _section(self, title: str, subtitle: str, body: str, kind: str = "detail") -> "Report":
        self.sections.append(
            f'<section class="panel reveal" data-kind="{esc(kind)}"><h2>{esc(title)}</h2>'
            + (f'<div class="hint">{esc(subtitle)}</div>' if subtitle else '<div style="height:12px"></div>')
            + body + "</section>")
        return self

    def flow(self, nodes: list[dict], title="Analysis flow", subtitle="") -> "Report":
        """Ordered input -> process -> output diagram with animated connectors."""
        out = ['<div class="flow">']
        for i, n in enumerate(nodes):
            if i:
                out.append('<div class="arrow"></div>')
            detail = {"step": i + 1, **n}
            out.append(
                f'<div class="node"{_inspect(detail, f"Analysis flow · step {i+1}")}>'
                f'<div class="num">STEP {i+1:02d}</div><div class="t">{esc(n.get("title", ""))}</div>'
                f'<div class="m">{esc(n.get("metric", ""))}</div><div class="d">{esc(n.get("detail", ""))}</div></div>')
        out.append("</div>")
        return self._section(title, subtitle or "Click any step to inspect its full contract.", "".join(out), "diagram")

    def bars(self, items: list[dict], title, subtitle="", unit="", tone="") -> "Report":
        vals = [float(x.get("value", 0) or 0) for x in items] or [0]
        top = max(vals) or 1
        out = ['<div class="bars">']
        for x in items:
            v = float(x.get("value", 0) or 0)
            w = max(1.5, 100 * v / top)
            label = esc(x.get("label", ""))
            detail = x.get("detail", x)
            out.append(
                f'<div class="barrow"{_inspect(detail, label)}><div class="lab">{label}</div>'
                f'<div class="track"><div class="fill {tone}" style="--w:{w:.2f}%"></div></div>'
                f'<div class="val">{num(v)}{esc(unit)}</div></div>')
        out.append("</div>")
        return self._section(title, subtitle, "".join(out), "diagram")

    def heatmap(self, rows: list[str], cols: list[str], cells: dict, title, subtitle="") -> "Report":
        vals = [float(v) for v in cells.values() if isinstance(v, (int, float))] or [0]
        top = max(vals) or 1
        out = [f'<div class="hm" style="grid-template-columns:1fr"><div class="hmrow" style="grid-template-columns:120px repeat({len(cols)},minmax(42px,1fr))">'
               '<div></div>' + "".join(f'<div class="hmlab">{esc(c)}</div>' for c in cols) + "</div>"]
        for r in rows:
            line = [f'<div class="hmrow" style="grid-template-columns:120px repeat({len(cols)},minmax(42px,1fr))"><div class="hmlab">{esc(r)}</div>']
            for c in cols:
                v = cells.get((r, c), 0)
                a = 0.10 + 0.85 * (float(v) / top if isinstance(v, (int, float)) else 0)
                bg = f"rgba(56,232,208,{a:.2f})" if v else "rgba(33,50,75,.35)"
                color = "#051018" if a > 0.55 else "#9db7d1"
                line.append(f'<div class="hmcell" style="background:{bg};color:{color}"'
                            f'{_inspect({"row": r, "col": c, "value": v}, f"{r} × {c}")}>{num(v)}</div>')
            line.append("</div>")
            out.append("".join(line))
        out.append('</div><div class="legend"><span>Scale</span><i style="background:rgba(56,232,208,.1)"></i>'
                   f'<span>0</span><i style="background:rgba(56,232,208,.95)"></i><span>{num(top)}</span>'
                   '<span>· click a cell for its exact value</span></div>')
        return self._section(title, subtitle, "".join(out), "diagram")

    def matrix(self, columns: list[dict], title, subtitle="") -> "Report":
        out = ['<div class="matrix">']
        for col in columns:
            out.append(f'<div class="mcol"><h3>{esc(col["name"])}</h3>')
            for chip in col.get("chips", []):
                cls = "chiplet crit" if chip.get("tone") == "crit" else "chiplet"
                out.append(f'<div class="{cls}"{_inspect(chip, str(chip.get("label", "")))}>'
                           f'<span>{esc(chip.get("label", ""))}</span><b>{num(chip.get("value", ""))}</b></div>')
            if not col.get("chips"):
                out.append('<div class="hint" style="margin:0">No mapped events</div>')
            out.append("</div>")
        out.append("</div>")
        return self._section(title, subtitle, "".join(out), "diagram")

    def graph(self, nodes: list[dict], edges: list[dict], title, subtitle="") -> "Report":
        """Animated column-layout node-link SVG diagram."""
        groups = list(dict.fromkeys(n["group"] for n in nodes))
        by_group = {g: [n for n in nodes if n["group"] == g] for g in groups}
        pos = {}
        W, H = max(760, 200 * len(groups)), 520
        for gi, g in enumerate(groups):
            members = by_group[g]
            x = 110 + gi * (W - 220) / max(1, len(groups) - 1)
            for j, n in enumerate(members):
                y = 58 + (j + 0.5) * (H - 110) / max(1, len(members))
                pos[n["id"]] = (x, y)
        mx = max([n.get("weight", 1) for n in nodes] or [1])
        out = [f'<svg class="diagram" viewBox="0 0 {W} {H}" role="img">',
               f'<defs><linearGradient id="eg" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="{W}" y2="0">'
               '<stop offset="0" stop-color="#5b93ff" stop-opacity=".35"/>'
               '<stop offset=".5" stop-color="#38e8d0"/><stop offset="1" stop-color="#a77bff" stop-opacity=".25"/></linearGradient>'
               '<radialGradient id="ng"><stop offset="0" stop-color="#6ff5e1"/><stop offset="1" stop-color="#167a76"/></radialGradient>'
               '<filter id="glow"><feGaussianBlur stdDeviation="4" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>']
        for gi, g in enumerate(groups):
            x = 110 + gi * (W - 220) / max(1, len(groups) - 1)
            out.append(f'<text x="{x:.0f}" y="26" text-anchor="middle" fill="#8ba3bd" '
                       f'font-size="11" font-family="ui-monospace,Menlo,monospace">{esc(g.upper())}</text>')
        for e in edges:
            a, b = pos.get(e["source"]), pos.get(e["target"])
            if not a or not b:
                continue
            mxp = (a[0] + b[0]) / 2
            w = 1.2 + 3.2 * (e.get("weight", 1) / max(1, max(x.get("weight", 1) for x in edges)))
            bow = 7 if a[1] == b[1] else 0
            out.append(f'<path class="edge" data-node="{esc(e["source"])}" stroke-width="{w:.1f}" '
                       f'd="M{a[0]:.0f},{a[1]:.0f} C{mxp:.0f},{a[1]-bow:.0f} {mxp:.0f},{b[1]+bow:.0f} '
                       f'{b[0]:.0f},{b[1]:.0f}"/>')
        for n in nodes:
            x, y = pos[n["id"]]
            r = 8 + 11 * (n.get("weight", 1) / mx)
            out.append(f'<g class="gnode" data-node="{esc(n["id"])}"{_inspect(n, str(n.get("label", "")))}>'
                       f'<circle cx="{x:.0f}" cy="{y:.0f}" r="{r:.1f}" fill="url(#ng)" filter="url(#glow)"/>'
                       f'<text x="{x:.0f}" y="{y + r + 13:.0f}" class="glab">{esc(n["label"])}</text>'
                       f'<text x="{x:.0f}" y="{y + 4:.0f}" font-size="9" fill="#04121a" text-anchor="middle">{num(n.get("weight", ""))}</text></g>')
        out.append("</svg>")
        return self._section(title, subtitle or "Animated links show weighted relationships; click a node to trace its edges.", "".join(out), "diagram")

    def sankey(self, layers: list[dict], links: list[dict], title, subtitle="") -> "Report":
        """Proportional three-layer flow ribbons."""
        W, H = 900, 420
        out = [f'<svg class="diagram" viewBox="0 0 {W} {H}" role="img">',
               '<defs><linearGradient id="rib" x1="0" x2="1"><stop offset="0" stop-color="#5b93ff" stop-opacity=".55"/>'
               '<stop offset="1" stop-color="#38e8d0" stop-opacity=".28"/></linearGradient></defs>']
        totals = {}
        for l in links:
            totals[l["source"]] = totals.get(l["source"], 0) + l["value"]
            totals[l["target"]] = totals.get(l["target"], 0) + l["value"]
        xs = [60 + i * (W - 180) / max(1, len(layers) - 1) for i in range(len(layers))]
        cursor, boxes = {}, {}
        for li, layer in enumerate(layers):
            vals = [totals.get(n["id"], n.get("value", 0)) for n in layer["nodes"]]
            s = sum(vals) or 1
            usable = H - 90
            y = 45
            for n, v in zip(layer["nodes"], vals):
                h = max(12, usable * (v / s) - 10)
                boxes[n["id"]] = (xs[li], y, h, v)
                y += h + 10
            out.append(f'<text x="{xs[li]:.0f}" y="26" fill="#8ba3bd" font-size="11" '
                       f'font-family="ui-monospace,Menlo,monospace">{esc(layer["name"].upper())}</text>')
        for l in links:
            a, b = boxes.get(l["source"]), boxes.get(l["target"])
            if not a or not b:
                continue
            h1 = max(3, (a[2] * l["value"] / a[3]) if a[3] else 3)
            h2 = max(3, (b[2] * l["value"] / b[3]) if b[3] else 3)
            ya = a[1] + cursor.get(("s", l["source"]), 0)
            yb = b[1] + cursor.get(("t", l["target"]), 0)
            cursor[("s", l["source"])] = cursor.get(("s", l["source"]), 0) + h1
            cursor[("t", l["target"])] = cursor.get(("t", l["target"]), 0) + h2
            x1, x2 = a[0] + 130, b[0]
            out.append(f'<path d="M{x1:.0f},{ya:.0f} C{(x1+x2)/2:.0f},{ya:.0f} {(x1+x2)/2:.0f},{yb:.0f} {x2:.0f},{yb:.0f} '
                       f'L{x2:.0f},{yb+h2:.0f} C{(x1+x2)/2:.0f},{yb+h2:.0f} {(x1+x2)/2:.0f},{ya+h1:.0f} {x1:.0f},{ya+h1:.0f} Z" '
                       f'fill="url(#rib)" opacity=".75"{_inspect(l, "Flow link")}/>')
        for li, layer in enumerate(layers):
            for n in layer["nodes"]:
                x, y, h, v = boxes[n["id"]]
                out.append(f'<g{_inspect(n, str(n.get("label", "")))}><rect x="{x:.0f}" y="{y:.0f}" width="130" height="{h:.1f}" rx="6" '
                           f'fill="#12263c" stroke="#38e8d0" stroke-opacity=".55"/>'
                           f'<text x="{x+8:.0f}" y="{y+min(h/2,18):.0f}" fill="#e8f2fb" font-size="10" '
                           f'font-family="ui-monospace,Menlo,monospace">{esc(n["label"])}</text>'
                           f'<text x="{x+8:.0f}" y="{y+min(h/2+14,32):.0f}" fill="#38e8d0" font-size="9" '
                           f'font-family="ui-monospace,Menlo,monospace">{num(v)}</text></g>')
        out.append("</svg>")
        return self._section(title, subtitle or "Ribbon thickness is proportional to the measured value.", "".join(out), "diagram")

    def donut(self, items: list[dict], title, subtitle="") -> "Report":
        total = sum(float(x["value"]) for x in items) or 1
        colors = ["#38e8d0", "#5b93ff", "#a77bff", "#ffb454", "#ff6b81", "#5ce6a5"]
        off, r, c = 0.0, 62, 2 * math.pi * 62
        out = ['<div class="donutwrap"><svg width="180" height="180" viewBox="0 0 180 180">']
        for i, x in enumerate(items):
            frac = float(x["value"]) / total
            out.append(f'<circle cx="90" cy="90" r="{r}" fill="none" stroke="{colors[i%len(colors)]}" stroke-width="22" '
                       f'stroke-dasharray="{c*frac:.2f} {c:.2f}" stroke-dashoffset="{-c*off:.2f}" '
                       f'transform="rotate(-90 90 90)"{_inspect(x, str(x.get("label", "")))}/>')
            off += frac
        out.append(f'<text x="90" y="86" text-anchor="middle" fill="#e8f2fb" font-size="22" font-family="ui-monospace,Menlo,monospace">{num(total)}</text>'
                   '<text x="90" y="105" text-anchor="middle" fill="#8ba3bd" font-size="10">TOTAL</text></svg><div class="dlegend">')
        for i, x in enumerate(items):
            out.append(f'<div><i style="background:{colors[i%len(colors)]}"></i>{esc(x["label"])} · <b>{num(x["value"])}</b> '
                       f'({100*float(x["value"])/total:.1f}%)</div>')
        out.append("</div></div>")
        return self._section(title, subtitle, "".join(out), "diagram")

    def radar(self, axes: list[str], series: list[dict], title, subtitle="") -> "Report":
        W, H, cx, cy, R = 520, 380, 260, 190, 135
        n = len(axes) or 1
        out = [f'<div class="radarwrap"><svg width="{W}" height="{H}" viewBox="0 0 {W} {H}" class="diagram">']
        for ring in (0.25, 0.5, 0.75, 1):
            pts = " ".join(f"{cx+R*ring*math.sin(2*math.pi*i/n):.1f},{cy-R*ring*math.cos(2*math.pi*i/n):.1f}" for i in range(n))
            out.append(f'<polygon points="{pts}" fill="none" stroke="#21324b"/>')
        for i, a in enumerate(axes):
            x, y = cx + R * math.sin(2 * math.pi * i / n), cy - R * math.cos(2 * math.pi * i / n)
            out.append(f'<line x1="{cx}" y1="{cy}" x2="{x:.1f}" y2="{y:.1f}" stroke="#21324b"/>')
            lx, ly = cx + (R + 26) * math.sin(2 * math.pi * i / n), cy - (R + 26) * math.cos(2 * math.pi * i / n)
            out.append(f'<text x="{lx:.1f}" y="{ly:.1f}" text-anchor="middle" fill="#8ba3bd" font-size="9.5" '
                       f'font-family="ui-monospace,Menlo,monospace">{esc(a)}</text>')
        top = max([max(s["values"]) for s in series if s["values"]] or [1]) or 1
        for si, s in enumerate(series):
            pts = " ".join(f"{cx+R*(v/top)*math.sin(2*math.pi*i/n):.1f},{cy-R*(v/top)*math.cos(2*math.pi*i/n):.1f}"
                           for i, v in enumerate(s["values"]))
            color = ["#38e8d0", "#a77bff", "#ffb454"][si % 3]
            out.append(f'<polygon points="{pts}" fill="{color}" fill-opacity=".18" stroke="{color}" stroke-width="2" '
                       f'filter="url(#glow)"{_inspect(s, s.get("name", ""))}/>')
        out.append('<defs><filter id="glow"><feGaussianBlur stdDeviation="3"/></filter></defs></svg><div class="dlegend">')
        for si, s in enumerate(series):
            out.append(f'<div><i style="background:{["#38e8d0","#a77bff","#ffb454"][si%3]}"></i>{esc(s["name"])}</div>')
        out.append("</div></div>")
        return self._section(title, subtitle, "".join(out), "diagram")

    def timeline(self, items: list[dict], title, subtitle="") -> "Report":
        out = ['<div class="tl">']
        for x in items:
            out.append(f'<div class="tli"{_inspect(x, str(x.get("title", "")))}>'
                       f'<div class="t">{esc(x.get("time", ""))}</div><div class="h">{esc(x.get("title", ""))}</div>'
                       f'<div class="b">{esc(x.get("body", ""))}</div></div>')
        out.append("</div>")
        return self._section(title, subtitle, "".join(out), "diagram")

    def table(self, headers: list[str], rows: list[list], title, subtitle="") -> "Report":
        out = ["<table><thead><tr>" + "".join(f"<th>{esc(h)}</th>" for h in headers) + "</tr></thead><tbody>"]
        for row in rows:
            out.append("<tr>" + "".join(f"<td class='mono'>{esc(c)}</td>" for c in row) + "</tr>")
        out.append("</tbody></table>")
        return self._section(title, subtitle, "".join(out))

    def cards(self, items: list[dict], title, subtitle="") -> "Report":
        out = ['<div class="cards">']
        for x in items:
            tone = x.get("tone", "")
            out.append(f'<div class="card"{_inspect(x, str(x.get("title", "")))}>'
                       f'<div class="t">{esc(x.get("title", ""))}</div><div class="m">{esc(x.get("meta", ""))}</div>'
                       f'<div class="b">{esc(x.get("body", ""))}</div>'
                       f'<span class="tag {esc(tone)}">{esc(x.get("tag", ""))}</span></div>')
        out.append("</div>")
        return self._section(title, subtitle, "".join(out))

    def checks(self, items: list[dict], title, subtitle="") -> "Report":
        out = ['<div class="checks">']
        for x in items:
            tone = x.get("tone", "")
            out.append(f'<div class="check {esc(tone)}"{_inspect(x, str(x.get("text", "")))}>'
                       f'<i>{esc(x.get("status", "OK"))}</i><span>{esc(x.get("text", ""))}</span></div>')
        out.append("</div>")
        return self._section(title, subtitle, "".join(out))

    def references(self, items: list[dict], title="Internet reference data",
                   subtitle="Verified public sources; links open the original external pages") -> "Report":
        """Clickable citation cards plus a plain citation table for text extractors."""
        cards, rows = [], []
        for x in items:
            meta = f'{esc(x.get("source", ""))} · {esc(x.get("id", ""))}'
            if x.get("tactic"):
                meta += f' · {esc(x["tactic"])}'
            cards.append(
                f'<a class="card ref" href="{esc(x.get("url", ""))}" target="_blank" rel="noopener noreferrer">'
                f'<div class="t">{esc(x.get("title", ""))} <span class="ext">&#8599;</span></div>'
                f'<div class="m">{meta}</div><div class="b">{esc(x.get("summary", ""))}</div>'
                f'<span class="tag violet">{esc(x.get("relevance", "") or x.get("category", ""))}</span></a>')
            rows.append([x.get("id", ""), x.get("source", ""), x.get("title", ""),
                         x.get("tactic", "") or x.get("category", ""), x.get("url", "")])
        body = '<div class="cards">' + "".join(cards) + '</div>'
        body += ('<div style="height:16px"></div><table><thead><tr>'
                 '<th>ID</th><th>Source</th><th>Title</th><th>Tactic / category</th><th>URL</th>'
                 '</tr></thead><tbody>' + "".join("<tr>" + "".join(f"<td class='mono'>{esc(c)}</td>" for c in row) + "</tr>"
                                                  for row in rows) + "</tbody></table>")
        return self._section(title, subtitle, body)

    def note(self, text: str, tone="", title="Method and guardrails") -> "Report":
        return self._section(title, "", f'<div class="note {esc(tone)}">{esc(text)}</div>')

    def json(self, data, title="Full report data", subtitle="Click-to-inspect panels use the same embedded payload.") -> "Report":
        return self._section(title, subtitle, f"<pre>{esc(json.dumps(data, indent=2, ensure_ascii=False, default=str))}</pre>")

    def write(self, path: str | Path | None = None) -> Path:
        p = Path(path or RESULTS / f"{self.slug}.html")
        p.parent.mkdir(parents=True, exist_ok=True)
        badges = "".join(f'<span class="pill {esc(tone)}">{esc(text)}</span>' for text, tone in self.badges)
        kpis = "".join(f'<div class="kpi"><div class="n">{esc(n)}</div><div class="l">{esc(l)}</div>'
                       f'<div class="d">{esc(d)}</div></div>' for n, l, d in self.kpis)
        nav = "".join(f'<a class="chip" href="{esc(s["file"])}">{esc(s["label"])}</a>' for s in self.siblings[:12])
        meta = f"skill: {self.skill} · generated: {self.generated_at} · source: local dataset / regenerated flow outputs"
        signature, label, theme_css = theme_for(self.skill or self.slug, self.theme)
        doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(self.title)} · sec-event-mcp</title><style>{CSS}</style>{theme_css}</head>
<body data-signature="{signature}" class="focus">
<header class="top"><div class="sig" aria-hidden="true"></div><h1>{esc(self.title)}</h1><div class="sub">{esc(self.subtitle)}</div>
<div class="sub">{esc(meta)}</div><div class="badges"><span class="pill">HTML REPORT</span>
{('<span class="pill b">STAGE ' + esc(self.stage) + '</span>') if self.stage != "" else ''}
{badges}<span class="pill a">{label}</span></div></header>
<div class="bar"><button id="motion" class="on">Effects on</button><button id="replay">Replay</button>
<button id="focus" class="on">Show details</button><button id="reset">Reset</button>
<a class="chip" href="gallery.html">Gallery</a>{nav}</div>
<main><div class="kpis">{kpis}</div>{''.join(self.sections)}</main>
<div class="inspector" id="inspector"><h3 id="ititle"></h3>
<div style="margin-bottom:10px"><button id="copy">Copy JSON</button> <button id="close">Close</button></div>
<pre id="ibody" style="max-height:none"></pre></div>
<footer>Generated by sec_event_mcp/html_report.py · no external assets · no credentials · deterministic from local logs</footer>
<script>{JS}</script></body></html>"""
        p.write_text(doc, encoding="utf-8")
        return p


def gallery(entries: list[dict], path: str | Path | None = None) -> Path:
    """Write the index page linking every skill report."""
    p = Path(path or RESULTS / "gallery.html")
    cards = "".join(
        f'<a class="card" href="{esc(e["file"])}" title="Open {esc(e["label"])}">'
        f'<div class="t">{esc(e["label"])}</div>'
        f'<div class="m">{esc(e["file"])}</div><div class="b">{esc(e.get("description", ""))}</div>'
        f'<span class="tag {esc(e.get("tone", ""))}">{esc(e.get("category", "SKILL"))}</span></a>'
        for e in entries)
    head = ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>Skill HTML gallery · sec-event-mcp</title><style>" + CSS + "</style></head><body>")
    doc = (head + f'<header class="top"><h1>Skill HTML gallery</h1>'
           f'<div class="sub">Every skill regenerates a self-contained animated HTML report with clear analysis diagrams.</div>'
           f'<div class="badges"><span class="pill">{len(entries)} REPORTS</span><span class="pill b">OFFLINE</span>'
           f'<span class="pill v">ANIMATED DIAGRAMS</span><span class="pill a">SELF-CONTAINED</span></div></header>'
           f'<div class="bar"><button id="motion" class="on">Effects on</button><button id="replay">Replay</button>'
           f'<button id="focus">Focus diagrams</button><button id="reset">Reset</button>'
           f'<a class="chip" href="workbuddy_task_prompts.html">Task prompts</a></div>'
           f'<main><div class="kpis"><div class="kpi"><div class="n">{len(entries)}</div><div class="l">HTML reports</div>'
           f'<div class="d">One per skill</div></div><div class="kpi"><div class="n">{len(set(e.get("category") for e in entries))}</div>'
           f'<div class="l">Categories</div><div class="d">Flow + analysis + expert</div></div>'
           f'<div class="kpi"><div class="n">0</div><div class="l">External assets</div><div class="d">Fully offline</div></div></div>'
           f'<section class="panel reveal"><h2>All skill reports</h2><div class="hint">Open any report; every one contains KPIs, an analysis flow diagram and data-driven charts.</div>'
           f'<div class="cards">{cards}</div></section></main>'
           '<div class="inspector" id="inspector"><h3 id="ititle"></h3><div style="margin-bottom:10px">'
           '<button id="copy">Copy JSON</button> <button id="close">Close</button></div><pre id="ibody" style="max-height:none"></pre></div>'
           '<footer>Generated by sec_event_mcp/html_report.py · all content derived from local logs</footer>'
           f'<script>{JS}</script></body></html>')
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(doc, encoding="utf-8")
    return p
