"""Research experiments on generated networks.

apa experiment   RQ1-3: how many fixes each patching strategy needs to cut every path to the
                 crown jewels, how fast each lowers risk, how much effort is wasted on
                 vulnerabilities no attack path uses, and what network segmentation changes.
apa bench        RQ4: how the hand-written algorithms scale with graph size.
apa report       figures, results/summary.md and the README results section.
"""
from __future__ import annotations

import json
import re
import statistics
import time
from collections import deque
from pathlib import Path

from . import analysis as A
from . import graph
from .algorithms import bfs, dijkstra, min_vertex_cut, yen_k_shortest
from .generate import generate

STRATS = list(A.STRATEGIES)


def on_some_path(ag) -> set[int]:
    """Fixable nodes that lie on at least one path from the attacker to a crown jewel."""
    fwd = bfs(ag.g, ag.start)
    rev = [[] for _ in range(ag.g.n)]
    for u, v, _ in ag.g.edges():
        rev[v].append(u)
    back = [False] * ag.g.n
    back[ag.goal] = True
    q = deque([ag.goal])
    while q:
        u = q.popleft()
        for v in rev[u]:
            if not back[v]:
                back[v] = True
                q.append(v)
    return {i for i in ag.fixes() if fwd[i] != -1 and back[i]}


def run_network(ag, curve_k: int, patches_only: bool = False) -> dict:
    """patches_only: stored credentials can't be removed, so every strategy can only patch CVEs.
    This is the fair comparison for CVSS-based strategies, which can't rank credentials at all."""
    if patches_only:
        for n in ag.info:
            if n.kind == "cred":
                n.fixable = False
    relevant = on_some_path(ag)
    out = {"nodes": ag.g.n, "edges": ag.g.m, "fixes_available": len(ag.fixes()), "fixes_on_paths": len(relevant),
           "hosts": len(ag.net.hosts), "reachable_hosts": len(A.compromised_hosts(ag)),
           "best_path": A.best_path(ag)[0]}
    for key, (_, fn) in A.STRATEGIES.items():
        order = fn(ag)
        need = A.fixes_to_disconnect(ag, order)
        used = order[:need] if need else order
        out[f"{key}_fixes"] = need
        out[f"{key}_wasted"] = (sum(1 for v in used if v not in relevant) / len(used)) if used else 0.0
        out[f"{key}_curve"] = A.risk_curve(ag, order, range(curve_k + 1))
    return out


def cmd_experiment(args) -> None:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    sizes = [int(s) for s in args.sizes.split(",")]
    rows, t0 = [], time.time()
    for flat in ([False, True] if args.flat else [False]):
        for n in (sizes if not flat else [args.flat_size]):
            for seed in range(args.seeds):
                ag = graph.build(generate(n, seed, vuln_rate=args.vuln_rate, flat=flat))
                if not A.reachable(ag):
                    rows.append({"size": n, "seed": seed, "flat": flat, "reachable": False, "mode": "all"})
                    continue
                rows.append({"size": n, "seed": seed, "flat": flat, "reachable": True, "mode": "all",
                             **run_network(ag, args.curve_k)})
                if not flat:
                    rows.append({"size": n, "seed": seed, "flat": flat, "reachable": True, "mode": "patches",
                                 **run_network(ag, args.curve_k, patches_only=True)})
            print(f"  {'flat' if flat else 'segmented'} {n} hosts: {args.seeds} networks ({time.time() - t0:.0f}s)", flush=True)
    (out / "experiment.json").write_text(json.dumps(rows))
    print(f"wrote {out / 'experiment.json'}  ->  next: apa report")


def cmd_bench(args) -> None:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for n in [int(s) for s in args.sizes.split(",")]:
        net = generate(n, 0)
        t = {}
        start = time.perf_counter(); ag = graph.build(net); t["build"] = time.perf_counter() - start
        cost = {i: 1.0 for i in ag.fixes()}
        for name, fn in (("bfs", lambda: bfs(ag.g, ag.start)),
                         ("dijkstra", lambda: dijkstra(ag.g, ag.start)),
                         ("yen_k5", lambda: yen_k_shortest(ag.g, ag.start, ag.goal, 5)),
                         ("min_cut", lambda: min_vertex_cut(ag.g, ag.start, ag.goal, cost))):
            times = []
            for _ in range(args.repeats):
                s = time.perf_counter(); fn(); times.append(time.perf_counter() - s)
            t[name] = statistics.median(times)
        rows.append({"hosts": n, "nodes": ag.g.n, "edges": ag.g.m, **t})
        print(f"  {n:6d} hosts  {ag.g.n:7d} nodes {ag.g.m:8d} edges   " +
              "  ".join(f"{k} {v * 1e3:8.1f} ms" for k, v in t.items()), flush=True)
    (out / "bench.json").write_text(json.dumps(rows))
    print(f"wrote {out / 'bench.json'}")


# ---- report ------------------------------------------------------------------------

COLORS = {"cvss": "#d08c3f", "kev_cvss": "#c4607a", "greedy": "#3d6fb6", "mincut": "#2a9d6f"}


def _style(ax, title, xlabel, ylabel):
    ax.set_title(title, loc="left", fontsize=11)
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    ax.grid(alpha=0.25)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)


def cmd_report(args) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    res = Path(args.results)
    figs = res / "figures"
    figs.mkdir(parents=True, exist_ok=True)
    md = []
    rows = json.loads((res / "experiment.json").read_text()) if (res / "experiment.json").exists() else []
    seg = [r for r in rows if not r["flat"] and r["reachable"] and r.get("mode", "all") == "all"]
    seg_patch = [r for r in rows if not r["flat"] and r["reachable"] and r.get("mode") == "patches"]
    sizes = sorted({r["size"] for r in seg})

    def med(vals):
        vals = [v for v in vals if v is not None]
        return statistics.median(vals) if vals else float("nan")

    if seg:
        # fixes needed vs size
        fig, axes = plt.subplots(1, 2, figsize=(11, 4))
        for k in STRATS:
            axes[0].plot(sizes, [med([r[f"{k}_fixes"] for r in seg if r["size"] == n]) for n in sizes], "o-",
                         color=COLORS[k], label=A.STRATEGIES[k][0])
            ratios = [med([r[f"{k}_fixes"] / r["mincut_fixes"] for r in seg if r["size"] == n
                           and r[f"{k}_fixes"] and r["mincut_fixes"]]) for n in sizes]
            axes[1].plot(sizes, ratios, "o-", color=COLORS[k], label=A.STRATEGIES[k][0])
        _style(axes[0], "Fixes needed to cut every path to the crown jewels", "hosts in network", "fixes (median)")
        _style(axes[1], "Compared with the optimal (minimum cut)", "hosts in network", "x optimal (median)")
        axes[0].legend(frameon=False, fontsize=9)
        fig.tight_layout(); fig.savefig(figs / "fixes_by_size.png", dpi=150); plt.close(fig)

        # risk curve at the middle size
        mid = sizes[len(sizes) // 2]
        group = [r for r in seg if r["size"] == mid]
        fig, ax = plt.subplots(figsize=(6.5, 4))
        for k in STRATS:
            curves = [r[f"{k}_curve"] for r in group]
            mean = [statistics.mean(c[i] for c in curves) for i in range(len(curves[0]))]
            ax.plot(range(len(mean)), [m * 100 for m in mean], "o-", ms=3, color=COLORS[k], label=A.STRATEGIES[k][0])
        _style(ax, f"Risk after each fix ({mid}-host networks)", "fixes applied", "most likely attack path (%)")
        ax.legend(frameon=False, fontsize=9)
        fig.tight_layout(); fig.savefig(figs / "risk_curve.png", dpi=150); plt.close(fig)

        md += ["## Patching strategies on generated networks", "",
               f"{len(seg)} networks where an attacker could reach a crown jewel "
               f"({sum(1 for r in rows if not r['flat'] and not r['reachable'])} more had no such path).", "",
               "| Hosts | Fixes available | On an attack path | " + " | ".join(A.STRATEGIES[k][0] for k in STRATS) + " |",
               "|---:|---:|---:|" + "---:|" * len(STRATS)]
        for n in sizes:
            g = [r for r in seg if r["size"] == n]
            md.append(f"| {n} | {med([r['fixes_available'] for r in g]):.0f} | {med([r['fixes_on_paths'] for r in g]):.0f} | "
                      + " | ".join(f"{med([r[f'{k}_fixes'] for r in g]):.0f}" for k in STRATS) + " |")
        md += ["", "Median fixes needed to cut every path to the crown jewels.", "",
               "| Strategy | x optimal (median, all sizes) | Effort wasted on fixes no attack path uses | "
               f"Most likely path after 3 fixes ({mid} hosts) |", "|---|---:|---:|---:|"]
        for k in STRATS:
            ratio = med([r[f"{k}_fixes"] / r["mincut_fixes"] for r in seg if r[f"{k}_fixes"] and r["mincut_fixes"]])
            wasted = statistics.mean(r[f"{k}_wasted"] for r in seg)
            after3 = statistics.mean(r[f"{k}_curve"][3] for r in group)
            md.append(f"| {A.STRATEGIES[k][0]} | {ratio:.1f}x | {wasted:.0%} | {after3:.0%} |")
        never = sum(1 for r in seg if r["mincut_fixes"] is None)
        if never:
            md += ["", f"In {never} networks an unpatchable route remained, so no strategy could cut every path."]

    if seg_patch:
        md += ["", "## Patches only (fair comparison)", "",
               "CVSS-based strategies can't rank stored credentials (they have no score), so here no strategy may "
               "remove them: every strategy can only patch CVEs.", "",
               "| Hosts | " + " | ".join(A.STRATEGIES[k][0] for k in STRATS) + " | Networks with no possible cut |",
               "|---:|" + "---:|" * (len(STRATS) + 1)]
        for n in sizes:
            g = [r for r in seg_patch if r["size"] == n]
            ok = [r for r in g if r["mincut_fixes"] is not None]
            md.append(f"| {n} | " + " | ".join(f"{med([r[f'{k}_fixes'] for r in ok]):.0f}" for k in STRATS)
                      + f" | {len(g) - len(ok)} of {len(g)} |")
        md += ["", "| Strategy | x optimal (median, all sizes) | Most likely path after 3 fixes (all sizes) |", "|---|---:|---:|"]
        for k in STRATS:
            ok = [r for r in seg_patch if r[f"{k}_fixes"] and r["mincut_fixes"]]
            ratio = med([r[f"{k}_fixes"] / r["mincut_fixes"] for r in ok])
            md.append(f"| {A.STRATEGIES[k][0]} | {ratio:.1f}x | {statistics.mean(r[f'{k}_curve'][3] for r in seg_patch):.0%} |")

    flat = [r for r in rows if r["flat"] and r["reachable"]]
    if flat:
        n = flat[0]["size"]
        segn = [r for r in seg if r["size"] == n]
        md += ["", f"## What segmentation buys ({n} hosts)", "",
               "| Network | Hosts an attacker can reach | Most likely attack path | Smallest fix set |", "|---|---:|---:|---:|"]
        for name, g in (("Segmented", segn), ("Flat (internal zones fully open)", flat)):
            if g:
                md.append(f"| {name} | {statistics.mean(r['reachable_hosts'] / r['hosts'] for r in g):.0%} | "
                          f"{statistics.mean(r['best_path'] for r in g):.0%} | {med([r['mincut_fixes'] for r in g]):.0f} |")

    if (res / "bench.json").exists():
        b = json.loads((res / "bench.json").read_text())
        fig, ax = plt.subplots(figsize=(6.5, 4))
        for name, c in (("bfs", "#9aa3b2"), ("dijkstra", "#3d6fb6"), ("yen_k5", "#c4607a"), ("min_cut", "#2a9d6f")):
            ax.plot([r["edges"] for r in b], [r[name] * 1e3 for r in b], "o-", color=c,
                    label={"bfs": "BFS", "dijkstra": "Dijkstra", "yen_k5": "Yen (k=5)", "min_cut": "Min cut (Dinic)"}[name])
        ax.set_xscale("log"); ax.set_yscale("log")
        _style(ax, "Algorithm running time", "edges in attack graph", "milliseconds (median)")
        ax.legend(frameon=False, fontsize=9)
        fig.tight_layout(); fig.savefig(figs / "bench.png", dpi=150); plt.close(fig)
        md += ["", "## Algorithm scaling", "", "| Hosts | Nodes | Edges | BFS | Dijkstra | Yen (k=5) | Min cut |",
               "|---:|---:|---:|---:|---:|---:|---:|"]
        for r in b:
            md.append(f"| {r['hosts']:,} | {r['nodes']:,} | {r['edges']:,} | {r['bfs'] * 1e3:.1f} ms | "
                      f"{r['dijkstra'] * 1e3:.1f} ms | {r['yen_k5'] * 1e3:.1f} ms | {r['min_cut'] * 1e3:.1f} ms |")

    text = "\n".join(md) + "\n"
    (res / "summary.md").write_text("# Results\n\n" + text)
    print(f"wrote {res / 'summary.md'} and figures in {figs}")
    readme = Path(args.readme) if args.readme else None
    if readme and readme.exists():
        block = ("<!-- results:start -->\n_Generated by `apa report`._\n\n"
                 f"![Fixes needed by strategy]({figs.as_posix()}/fixes_by_size.png)\n\n"
                 + text.replace("## ", "### ") + "\n<!-- results:end -->")
        s = readme.read_text(encoding="utf-8")
        readme.write_text(re.sub(r"<!-- results:start -->.*?<!-- results:end -->", lambda _: block, s, flags=re.S),
                          encoding="utf-8")
        print(f"updated the Results section of {readme}")


def add_commands(sub) -> None:
    e = sub.add_parser("experiment", help="compare patching strategies on generated networks")
    e.add_argument("--sizes", default="50,100,200,400")
    e.add_argument("--seeds", type=int, default=30)
    e.add_argument("--vuln-rate", type=float, default=0.3)
    e.add_argument("--curve-k", type=int, default=10)
    e.add_argument("--flat", action=argparse_true(), default=True, help="also run flat (unsegmented) networks")
    e.add_argument("--flat-size", type=int, default=200)
    e.add_argument("--out", default="results")
    e.set_defaults(func=cmd_experiment)

    b = sub.add_parser("bench", help="time the algorithms on growing networks")
    b.add_argument("--sizes", default="100,200,400,800,1600,3200,6400")
    b.add_argument("--repeats", type=int, default=3)
    b.add_argument("--out", default="results")
    b.set_defaults(func=cmd_bench)

    r = sub.add_parser("report", help="figures and summary from experiment/bench results")
    r.add_argument("--results", default="results")
    r.add_argument("--readme", default="README.md")
    r.set_defaults(func=cmd_report)


def argparse_true():
    import argparse
    return argparse.BooleanOptionalAction
