"""What the attack graph says: reachable hosts, likely attack paths, the cheapest fixes, and
how different patching strategies compare.

Patching strategies (each produces an order in which to apply fixes):

cvss        highest CVSS base score first (the most common practice)
kev_cvss    CVEs known to be exploited in the wild (CISA KEV) first, then by CVSS
            (roughly CISA's Binding Operational Directive 22-01)
greedy      graph-aware: repeatedly fix the item on the current most likely attack path
            whose removal hurts the attacker most
mincut      the provably smallest set of fixes that cuts every path (max-flow/min-cut),
            applied in greedy order

Fixes are patches (one CVE on one host) and removing stored admin credentials, each costing 1.
Unpatchable CVEs are never chosen.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

from .algorithms import INF, bfs, dijkstra, min_vertex_cut, path_to, yen_k_shortest
from .graph import AttackGraph


@dataclass
class Step:
    node: int
    label: str
    detail: str
    kind: str
    probability: float


@dataclass
class AttackPath:
    probability: float
    nodes: list[int]
    steps: list[Step]


def describe_path(ag: AttackGraph, path: list[int]) -> AttackPath:
    steps = []
    for u, v in zip(path, path[1:]):
        n = ag.info[v]
        if n.kind in ("vuln", "cred", "domain_admin"):
            steps.append(Step(v, n.label, n.detail, n.kind, ag.prob[(u, v)]))
    return AttackPath(ag.path_probability(path), path, steps)


def compromised_hosts(ag: AttackGraph, banned=frozenset()) -> dict[str, str]:
    parent = bfs(ag.g, ag.start, banned)
    out: dict[str, str] = {}
    for i, n in enumerate(ag.info):
        if n.kind == "priv" and parent[i] != -1:
            if n.level == "admin" or n.host not in out:
                out[n.host] = n.level
    return out


def best_path(ag: AttackGraph, banned=frozenset()) -> tuple[float, list[int]]:
    """(probability, nodes) of the most likely attack path; (0, []) if the goal is unreachable."""
    dist, prev = dijkstra(ag.g, ag.start, ag.goal, banned)
    if dist[ag.goal] == INF:
        return 0.0, []
    return math.exp(-dist[ag.goal]), path_to(prev, ag.start, ag.goal)


def top_paths(ag: AttackGraph, k: int = 5, banned=frozenset()) -> list[AttackPath]:
    return [describe_path(ag, p) for _, p in yen_k_shortest(ag.g, ag.start, ag.goal, k, banned)]


def reachable(ag: AttackGraph, banned=frozenset()) -> bool:
    return bfs(ag.g, ag.start, banned)[ag.goal] != -1


def minimum_fix_set(ag: AttackGraph) -> tuple[float, set[int]]:
    cost = {i: 1.0 for i in ag.fixes()}
    return min_vertex_cut(ag.g, ag.start, ag.goal, cost)


# ---- strategies -----------------------------------------------------------------

def order_cvss(ag: AttackGraph) -> list[int]:
    return sorted(ag.fixes(), key=lambda i: (-(ag.info[i].cvss or 0.0), ag.info[i].label))


def order_kev_cvss(ag: AttackGraph) -> list[int]:
    return sorted(ag.fixes(), key=lambda i: (not ag.info[i].kev, -(ag.info[i].cvss or 0.0), ag.info[i].label))


def _greedy(ag: AttackGraph, candidates_from_path, limit: int) -> list[int]:
    banned: set[int] = set()
    order: list[int] = []
    fixable = set(ag.fixes())
    while len(order) < limit:
        p, path = best_path(ag, banned)
        if not path:
            break
        options = [v for v in candidates_from_path(path) if v in fixable and v not in banned]
        if not options:
            break                       # the best path has nothing left we're allowed to fix
        # pick the option whose removal leaves the attacker the weakest best path
        scored = []
        for v in options:
            q, _ = best_path(ag, banned | {v})
            scored.append((q, ag.info[v].label, v))
        _, _, pick = min(scored)
        banned.add(pick)
        order.append(pick)
    return order


def order_greedy(ag: AttackGraph, limit: int = 10_000) -> list[int]:
    return _greedy(ag, lambda path: path, limit)


def order_mincut(ag: AttackGraph) -> list[int]:
    value, cut = minimum_fix_set(ag)
    if value == INF:
        return []
    return _greedy(ag, lambda path: [v for v in path if v in cut], len(cut))


STRATEGIES = {
    "cvss": ("Highest CVSS first", order_cvss),
    "kev_cvss": ("Known-exploited (KEV) first, then CVSS", order_kev_cvss),
    "greedy": ("Graph-aware greedy", order_greedy),
    "mincut": ("Minimum cut (optimal)", order_mincut),
}


def fixes_to_disconnect(ag: AttackGraph, order: list[int]) -> int | None:
    """Smallest k such that applying order[:k] makes the goal unreachable (None if never).
    Removing more nodes never re-connects the graph, so binary search works."""
    if not reachable(ag):
        return 0
    if reachable(ag, frozenset(order)):
        return None
    lo, hi = 1, len(order)
    while lo < hi:
        mid = (lo + hi) // 2
        if reachable(ag, frozenset(order[:mid])):
            lo = mid + 1
        else:
            hi = mid
    return lo


def risk_curve(ag: AttackGraph, order: list[int], ks) -> list[float]:
    """Probability of the most likely attack path after applying the first k fixes."""
    return [best_path(ag, frozenset(order[:k]))[0] for k in ks]


def compare_strategies(ag: AttackGraph, curve_points: int = 10) -> dict[str, dict]:
    out = {}
    for key, (label, fn) in STRATEGIES.items():
        order = fn(ag)
        n = fixes_to_disconnect(ag, order)
        out[key] = {
            "label": label, "order": order, "fixes_needed": n,
            "curve": risk_curve(ag, order, range(curve_points + 1)),
        }
    return out
