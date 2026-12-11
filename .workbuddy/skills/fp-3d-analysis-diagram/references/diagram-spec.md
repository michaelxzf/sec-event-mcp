# 3D diagram specification

## Data contract

Input: the JSON emitted by `fp-correlation-analyst/scripts/correlate.py`, with
`rulings[]`, `threshold`, `generated_at`, `source`, and `signatures`. Output: one
standalone HTML file with an embedded JSON payload (`#payload`) containing
`focus`, `threshold`, `nodes[]`, `edges[]`, `nodeById`, `generated_at`, `source`,
`correlated`.

Selection: `--uid` chooses a specific ruling; otherwise the false-positive ruling
with the highest `(confidence, score)` is used.

## Coordinate system

| Axis | Meaning | Placement |
| --- | --- | --- |
| X | correlation time / neighbourhood | correlated peers on a circle of radius 2, entity peers from −3.4 to +2.1 |
| Y | evidence strength | benign signal nodes above the focal plane, malicious below; magnitude scales with \|weight\| |
| Z | connector / source layer | `elastic` −1.8, `splunk` 0.0, `wazuh` 1.8 |

Focal alert sits at the origin. Signal nodes occupy a circle of radius 3.3 in the
XZ plane, with their Y set by direction and weight. A deterministic SHA-256 jitter
derived from the peer uid avoids overlapping nodes.

Projection is a real 3D pipeline: yaw rotation about Y, pitch about X, then
perspective `f = 5.5 / (5.5 + z)`, scaled by `min(W,H)/9 * zoom`. Nodes and edges
are depth-sorted before drawing, so the scene responds correctly to rotation.

## Nodes and edges

| Kind | Color | Radius | Meaning |
| --- | --- | --- | --- |
| `focus` | amber `#f2a03d` | 15·s (with glow) | the alert being explained |
| `benign` | teal `#38d9c0` | (7 + min(6,\|w\|·1.6))·s | signal supporting a benign ruling |
| `malicious` | red `#ff6b78` | same | signal supporting keeping the alert |
| `peer` | blue `#4b8cff` | 8·s | correlated alert sharing the signature, with benign context |
| `nearby` | gray `#6c7f99` | 5·s | entity peer (shared `src_ip`, within the time window) |

Solid colored edges connect signal nodes to the focal alert; line width scales
with `|weight|`. Dashed blue edges connect correlated peers; thin dashed gray
edges connect entity peers.

## Dynamic controls

- `requestAnimationFrame` loop with slow auto-rotation (`yaw += 0.0022`).
- Pointer drag adjusts yaw/pitch; pitch clamped to ±1.3 rad.
- Wheel zoom clamped to 0.45–2.4.
- Hover hit-testing on projected node centers shows a tooltip and updates the
  "Node detail" panel; click pins a node; clicking empty space unpins.
- Layer toggles filter `peers` and `signals` for both nodes and edges.
- Reset view restores `yaw=0.62`, `pitch=-0.32`, `zoom=1`.

## Side panel

"Why plausibly ruled out" shows the ruling's `rationale` verbatim. The evidence
gauge shows score vs threshold with confidence; signals list each `name`, signed
`weight` and `evidence` as a bar; node detail shows the hovered/pinned node;
footer reports generation time, node/edge counts, correlated-peer count and the
correlation source.

## Reading the diagram

Green satellites above the focal alert with thick edges = strong benign
explanation. Red satellites below = residual suspicion. Blue peers nearby in the
same Z layer = corroboration across the same connector; peers in other Z layers =
cross-source correlation. Sparse peers plus green evidence means the decision
rests on explicit context, not correlation; say so rather than implying
corroboration that is not present.
