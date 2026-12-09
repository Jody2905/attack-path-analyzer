"""Graph algorithms, written from scratch (no networkx) so the logic is visible and testable.

Graph: nodes are integers 0..n-1; edges are directed with a non-negative weight.

    BinaryHeap          min-heap priority queue                    push/pop O(log n)
    bfs                 reachability from a source                 O(V + E)
    dijkstra            cheapest path (here: most likely attack)   O((V + E) log V)
    yen_k_shortest      the k cheapest loop-free paths             O(k * V * (V + E) log V)
    Dinic               maximum flow                               O(V^2 E)
    min_vertex_cut      fewest/cheapest nodes to remove so the target is unreachable
                        (max-flow on a node-split graph; max-flow = min-cut theorem)

tests/test_algorithms.py checks every function against networkx on random graphs.
"""
from __future__ import annotations

import math
import sys
from collections import deque

INF = float("inf")


class Graph:
    def __init__(self, n: int = 0):
        self.adj: list[list[tuple[int, float]]] = [[] for _ in range(n)]

    @property
    def n(self) -> int:
        return len(self.adj)

    def add_node(self) -> int:
        self.adj.append([])
        return len(self.adj) - 1

    def add_edge(self, u: int, v: int, w: float = 1.0) -> None:
        if w < 0:
            raise ValueError("edge weights must be non-negative")
        self.adj[u].append((v, w))

    def edges(self):
        for u, out in enumerate(self.adj):
            for v, w in out:
                yield u, v, w

    @property
    def m(self) -> int:
        return sum(len(a) for a in self.adj)


class BinaryHeap:
    """Min-heap of (priority, item) pairs stored in a list; children of i are 2i+1 and 2i+2."""

    def __init__(self):
        self._a: list[tuple[float, int]] = []

    def __len__(self) -> int:
        return len(self._a)

    def push(self, priority: float, item: int) -> None:
        a = self._a
        a.append((priority, item))
        i = len(a) - 1
        while i > 0:                       # sift up
            parent = (i - 1) // 2
            if a[parent][0] <= a[i][0]:
                break
            a[parent], a[i] = a[i], a[parent]
            i = parent

    def pop(self) -> tuple[float, int]:
        a = self._a
        top = a[0]
        last = a.pop()
        if a:
            a[0] = last
            i, n = 0, len(a)
            while True:                    # sift down
                left, right, smallest = 2 * i + 1, 2 * i + 2, i
                if left < n and a[left][0] < a[smallest][0]:
                    smallest = left
                if right < n and a[right][0] < a[smallest][0]:
                    smallest = right
                if smallest == i:
                    break
                a[smallest], a[i] = a[i], a[smallest]
                i = smallest
        return top


def bfs(g: Graph, src: int, banned: set[int] | frozenset = frozenset()) -> list[int]:
    """parent[v] for every node reached from src (-1 = unreached, src's parent is itself)."""
    parent = [-1] * g.n
    if src in banned:
        return parent
    parent[src] = src
    q = deque([src])
    while q:
        u = q.popleft()
        for v, _ in g.adj[u]:
            if parent[v] == -1 and v not in banned:
                parent[v] = u
                q.append(v)
    return parent


def dijkstra(g: Graph, src: int, dst: int | None = None, banned_nodes=frozenset(),
             banned_edges=frozenset()) -> tuple[list[float], list[int]]:
    """Distances and predecessors from src. Stops early once dst is settled."""
    dist = [INF] * g.n
    prev = [-1] * g.n
    if src in banned_nodes:
        return dist, prev
    dist[src] = 0.0
    heap = BinaryHeap()
    heap.push(0.0, src)
    done = [False] * g.n
    while heap:
        d, u = heap.pop()
        if done[u]:
            continue                       # stale entry (lazy deletion instead of decrease-key)
        done[u] = True
        if u == dst:
            break
        for v, w in g.adj[u]:
            if v in banned_nodes or (u, v) in banned_edges:
                continue
            nd = d + w
            if nd < dist[v]:
                dist[v] = nd
                prev[v] = u
                heap.push(nd, v)
    return dist, prev


def path_to(prev: list[int], src: int, dst: int) -> list[int]:
    if dst != src and prev[dst] == -1:
        return []
    path = [dst]
    while path[-1] != src:
        path.append(prev[path[-1]])
    return path[::-1]


def path_cost(g: Graph, path: list[int]) -> float:
    total = 0.0
    for u, v in zip(path, path[1:]):
        total += min(w for x, w in g.adj[u] if x == v)
    return total


def yen_k_shortest(g: Graph, src: int, dst: int, k: int, banned_nodes=frozenset()) -> list[tuple[float, list[int]]]:
    """Yen's algorithm: the k cheapest loop-free paths, cheapest first."""
    dist, prev = dijkstra(g, src, dst, banned_nodes)
    if dist[dst] == INF:
        return []
    found = [(dist[dst], path_to(prev, src, dst))]
    candidates: list[tuple[float, list[int]]] = []
    seen = {tuple(found[0][1])}
    while len(found) < k:
        last = found[-1][1]
        for i in range(len(last) - 1):
            spur, root = last[i], last[: i + 1]
            # forbid the next edge of every found path that shares this root
            b_edges = {(p[i], p[i + 1]) for _, p in found if len(p) > i + 1 and p[: i + 1] == root}
            b_nodes = set(banned_nodes) | set(root[:-1])
            d2, p2 = dijkstra(g, spur, dst, b_nodes, b_edges)
            if d2[dst] == INF:
                continue
            new = root[:-1] + path_to(p2, spur, dst)
            if tuple(new) not in seen:
                seen.add(tuple(new))
                candidates.append((path_cost(g, new), new))
        if not candidates:
            break
        candidates.sort(key=lambda c: (c[0], len(c[1])))
        found.append(candidates.pop(0))
    return found


class Dinic:
    """Maximum flow with Dinic's algorithm (BFS level graph + blocking flows by DFS)."""

    def __init__(self, n: int):
        self.n = n
        self.to: list[int] = []
        self.cap: list[float] = []
        self.head: list[list[int]] = [[] for _ in range(n)]

    def add_edge(self, u: int, v: int, cap: float) -> None:
        self.head[u].append(len(self.to))
        self.to.append(v)
        self.cap.append(cap)
        self.head[v].append(len(self.to))      # residual (reverse) edge, index e ^ 1
        self.to.append(u)
        self.cap.append(0.0)

    def _levels(self, s: int, t: int) -> list[int] | None:
        level = [-1] * self.n
        level[s] = 0
        q = deque([s])
        while q:
            u = q.popleft()
            for e in self.head[u]:
                if self.cap[e] > 1e-12 and level[self.to[e]] < 0:
                    level[self.to[e]] = level[u] + 1
                    q.append(self.to[e])
        return level if level[t] >= 0 else None

    def _push(self, u: int, t: int, f: float, level, it) -> float:
        if u == t:
            return f
        while it[u] < len(self.head[u]):
            e = self.head[u][it[u]]
            v = self.to[e]
            if self.cap[e] > 1e-12 and level[v] == level[u] + 1:
                got = self._push(v, t, min(f, self.cap[e]), level, it)
                if got > 0:
                    self.cap[e] -= got
                    self.cap[e ^ 1] += got
                    return got
            it[u] += 1
        return 0.0

    def max_flow(self, s: int, t: int) -> float:
        sys.setrecursionlimit(max(10_000, self.n * 4))
        flow = 0.0
        while (level := self._levels(s, t)) is not None:
            it = [0] * self.n
            while (f := self._push(s, t, INF, level, it)) > 0:
                flow += f
                if flow == INF:
                    return INF
        return flow

    def reachable(self, s: int) -> list[bool]:
        """Nodes reachable from s in the residual graph (the source side of a minimum cut)."""
        seen = [False] * self.n
        seen[s] = True
        q = deque([s])
        while q:
            u = q.popleft()
            for e in self.head[u]:
                if self.cap[e] > 1e-12 and not seen[self.to[e]]:
                    seen[self.to[e]] = True
                    q.append(self.to[e])
        return seen


def min_vertex_cut(g: Graph, src: int, dst: int, cost: dict[int, float],
                   banned=frozenset()) -> tuple[float, set[int]]:
    """Cheapest set of nodes whose removal disconnects dst from src.

    Each node v is split into v_in -> v_out with capacity cost[v] (INF if it can't be removed);
    every original edge becomes v_out -> w_in with INF capacity. By the max-flow/min-cut theorem
    the maximum flow equals the cheapest cut, and the cut nodes are those whose v_in is reachable
    in the residual graph but whose v_out is not. Returns (INF, set()) if no finite cut exists.
    """
    din = Dinic(2 * g.n)
    for v in range(g.n):
        if v in banned:
            continue
        c = INF if v in (src, dst) else cost.get(v, INF)
        din.add_edge(2 * v, 2 * v + 1, c)
    for u, v, _ in g.edges():
        if u not in banned and v not in banned:
            din.add_edge(2 * u + 1, 2 * v, INF)
    flow = din.max_flow(2 * src + 1, 2 * dst)
    if flow == INF or math.isinf(flow):
        return INF, set()
    side = din.reachable(2 * src + 1)
    cut = {v for v in range(g.n) if v not in banned and side[2 * v] and not side[2 * v + 1]}
    return flow, cut
