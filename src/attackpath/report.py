"""Console summary and an interactive HTML report (vis-network) for one network."""
from __future__ import annotations

import html
import json
from pathlib import Path

from .analysis import compare_strategies, compromised_hosts, minimum_fix_set, top_paths
from .algorithms import INF
from .graph import AttackGraph

# vis-network (Apache-2.0 OR MIT), bundled so the report is one file that works offline.
VIS_JS = Path(__file__).with_name("assets") / "vis-network.min.js"

ZONE_COLORS = ["#4c78a8", "#f58518", "#54a24b", "#b279a2", "#e45756", "#72b7b2", "#eeca3b", "#9d755d"]


def analyze(ag: AttackGraph, k: int = 5) -> dict:
    value, cut = minimum_fix_set(ag)
    return {
        "compromised": compromised_hosts(ag),
        "paths": top_paths(ag, k),
        "min_fix_value": value,
        "min_fix_set": sorted(cut, key=lambda i: ag.info[i].label),
        "strategies": compare_strategies(ag),
    }


def console(ag: AttackGraph, res: dict) -> str:
    net = ag.net
    lines = [f"Network: {net.name}  ({len(net.hosts)} hosts, attack graph {ag.g.n} nodes / {ag.g.m} edges, "
             f"{len(ag.fixes())} possible fixes)", ""]
    comp = res["compromised"]
    lines.append(f"Hosts an attacker can reach: {len(comp)} of {len(net.hosts)}")
    for h, lvl in sorted(comp.items()):
        mark = "  <- crown jewel" if net.hosts[h].crown_jewel else ""
        lines.append(f"   {h:20s} {lvl}{mark}")
    lines.append("")
    if not res["paths"]:
        lines.append("No path reaches a crown jewel.")
        return "\n".join(lines)
    lines.append("Most likely attack paths to a crown jewel:")
    for i, p in enumerate(res["paths"], 1):
        lines.append(f" {i}. probability {p.probability:.1%}")
        for s in p.steps:
            lines.append(f"      - {s.label}" + (f"   [{s.detail}]" if s.detail else ""))
    lines.append("")
    if res["min_fix_value"] == INF:
        lines.append("No set of allowed fixes cuts every path (an unpatchable route remains).")
    else:
        lines.append(f"Smallest set of fixes that cuts every path ({int(res['min_fix_value'])}):")
        for i in res["min_fix_set"]:
            n = ag.info[i]
            lines.append(f"   - {n.label}   [{n.detail}]")
    lines.append("")
    lines.append("Fixes needed to cut every path, by strategy:")
    for key, s in res["strategies"].items():
        need = s["fixes_needed"]
        lines.append(f"   {s['label']:42s} {need if need is not None else 'never (unpatchable route)'}")
    return "\n".join(lines)


def html_report(ag: AttackGraph, res: dict) -> str:
    net = ag.net
    zones = net.zones
    zcolor = {z: ZONE_COLORS[i % len(ZONE_COLORS)] for i, z in enumerate(zones)}
    best = [v for v in (res["paths"][0].nodes if res["paths"] else []) if ag.info[v].kind != "zone"]
    best_edges = set(zip(best, best[1:]))
    cut = set(res["min_fix_set"])

    # explicit columns: start | each zone's entry points (vulns, creds) then its footholds | goal
    rank = {z: i for i, z in enumerate(zones)}

    def level(n) -> int:
        if n.kind == "start":
            return 0
        if n.kind == "goal":
            return 2 * len(zones) + 1
        if n.kind == "domain_admin":
            return 2 * len(zones)
        r = rank.get(n.zone, 0)
        return 2 * r + (1 if n.kind == "priv" else 0)

    nodes, edges = [], []
    for i, n in enumerate(ag.info):
        if n.kind == "zone":
            continue                       # hide helper nodes; draw edges through them instead
        shape = {"start": "star", "goal": "diamond", "priv": "dot", "vuln": "triangle", "cred": "square",
                 "domain_admin": "hexagon"}[n.kind]
        color = zcolor.get(n.zone, "#888") if n.kind in ("priv", "vuln", "cred") else (
            "#d62728" if n.kind in ("start", "goal") else "#333")
        title = n.label + (f"\nCVSS {n.cvss} {'KEV' if n.kev else ''}\n{n.detail}" if n.kind == "vuln" else
                           (f"\n{n.detail}" if n.detail else ""))
        if n.kind == "vuln" and not n.fixable:
            title += "\n(unpatchable)"
        nodes.append({"id": i, "label": n.label if n.kind != "vuln" else (n.cve or n.label), "shape": shape,
                      "color": {"background": color, "border": "#111" if i in cut else color},
                      "borderWidth": 3 if i in cut else 1, "title": title, "size": 18 if i in best else 12,
                      "level": level(n)})

    def visible_targets(u, seen):
        for v, _ in ag.g.adj[u]:
            if ag.info[v].kind == "zone":
                if v not in seen:
                    seen.add(v)
                    yield from visible_targets(v, seen)
            else:
                yield v

    for u in range(ag.g.n):
        if ag.info[u].kind == "zone":
            continue
        for v in set(visible_targets(u, set())):
            hot = (u, v) in best_edges
            p = ag.prob.get((u, v))
            edges.append({"from": u, "to": v, "arrows": "to", "color": "#d62728" if hot else "#bbb",
                          "width": 3 if hot else 1, "title": f"p = {p:.2f}" if p else ""})

    path_html = "".join(
        f"<li><b>{p.probability:.1%}</b><ol>" + "".join(
            f"<li>{html.escape(s.label)} <span class=muted>{html.escape(s.detail)}</span></li>" for s in p.steps)
        + "</ol></li>" for p in res["paths"])
    fix_html = ("<p>No set of allowed fixes cuts every path: an unpatchable route remains.</p>"
                if res["min_fix_value"] == INF else "<ul>" + "".join(
                    f"<li>{html.escape(ag.info[i].label)} <span class=muted>{html.escape(ag.info[i].detail)}</span></li>"
                    for i in res["min_fix_set"]) + "</ul>")
    strat_rows = "".join(
        f"<tr><td>{html.escape(s['label'])}</td><td>{s['fixes_needed'] if s['fixes_needed'] is not None else 'never'}</td>"
        f"<td>{' &rarr; '.join(f'{x:.0%}' for x in s['curve'][:6])}</td></tr>"
        for s in res["strategies"].values())
    legend = "".join(f"<span class=chip style='background:{c}'>{html.escape(z)}</span>" for z, c in zcolor.items())

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Attack paths: {html.escape(net.name)}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<script>{VIS_JS.read_text(encoding="utf-8")}</script>
<style>
 body {{ font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; color: #1d2433; background: #f6f7f9; }}
 header {{ padding: 1.25rem 2rem; background: #1d2433; color: #fff; }}
 header h1 {{ margin: 0; font-size: 1.35rem; }} header p {{ margin: .3rem 0 0; color: #c8cfdc; }}
 main {{ display: grid; grid-template-columns: minmax(0, 1.5fr) minmax(320px, 1fr); gap: 1.25rem; padding: 1.25rem 2rem; }}
 section {{ background: #fff; border: 1px solid #e3e6ec; border-radius: 10px; padding: 1rem 1.25rem; }}
 #graph {{ height: 72vh; }} h2 {{ font-size: 1rem; margin: .2rem 0 .6rem; }}
 .muted {{ color: #6b7385; font-size: .9em; }} table {{ border-collapse: collapse; width: 100%; font-size: .9rem; }}
 td, th {{ text-align: left; padding: .35rem .4rem; border-bottom: 1px solid #eef0f4; }}
 .chip {{ display: inline-block; color: #fff; border-radius: 99px; padding: .1rem .55rem; margin: 0 .25rem .25rem 0; font-size: .8rem; }}
 ol, ul {{ padding-left: 1.2rem; }} li {{ margin: .2rem 0; }}
 @media (max-width: 900px) {{ main {{ grid-template-columns: 1fr; }} }}
</style></head><body>
<header><h1>Attack paths: {html.escape(net.name)}</h1>
<p>{len(res['compromised'])} of {len(net.hosts)} hosts reachable by an attacker. Most likely path to a crown jewel:
{(res['paths'][0].probability if res['paths'] else 0):.0%}. Smallest set of fixes that cuts every path:
{('none possible' if res['min_fix_value'] == INF else int(res['min_fix_value']))}.</p></header>
<main>
<section><h2>Attack graph</h2><div class=muted>Red: most likely path. Thick black outline: smallest set of fixes.
Triangles are vulnerabilities, squares stored credentials, dots footholds (user/admin on a host). Hover for details.</div>
<div>{legend}</div><div id=graph></div></section>
<div>
<section><h2>Most likely attack paths</h2><ol>{path_html}</ol></section><br>
<section><h2>Smallest set of fixes that cuts every path</h2>{fix_html}</section><br>
<section><h2>Patching strategies</h2><table><tr><th>Strategy</th><th>Fixes to cut every path</th><th>Most likely path after 0, 1, 2&hellip; fixes</th></tr>{strat_rows}</table></section>
</div></main>
<script>
const nodes = new vis.DataSet({json.dumps(nodes)});
const edges = new vis.DataSet({json.dumps(edges)});
new vis.Network(document.getElementById('graph'), {{nodes, edges}}, {{
  layout: {{ hierarchical: {{ direction: 'LR', levelSeparation: 150, nodeSpacing: 60, shakeTowards: 'roots' }} }},
  physics: false, interaction: {{ hover: true }}, nodes: {{ font: {{ size: 11 }} }}, edges: {{ smooth: {{ type: 'cubicBezier' }} }}
}});
</script></body></html>"""
