"""Every hand-written algorithm is checked against networkx on random graphs."""
import math
import random

import networkx as nx
import pytest

from attackpath.algorithms import (INF, BinaryHeap, Graph, bfs, dijkstra, min_vertex_cut, path_cost, path_to,
                                   yen_k_shortest)


def random_graph(n, p, seed, weights=True):
    rng = random.Random(seed)
    g, G = Graph(n), nx.DiGraph()
    G.add_nodes_from(range(n))
    for u in range(n):
        for v in range(n):
            if u != v and rng.random() < p:
                w = round(rng.uniform(0, 5), 3) if weights else 1.0
                g.add_edge(u, v, w)
                G.add_edge(u, v, weight=w)
    return g, G


def test_heap_sorts():
    h, rng = BinaryHeap(), random.Random(0)
    xs = [rng.random() for _ in range(1000)]
    for i, x in enumerate(xs):
        h.push(x, i)
    out = [h.pop()[0] for _ in range(len(xs))]
    assert out == sorted(xs)


@pytest.mark.parametrize("seed", range(5))
def test_bfs_matches_networkx(seed):
    g, G = random_graph(60, 0.04, seed)
    parent = bfs(g, 0)
    assert {v for v in range(60) if parent[v] != -1} == nx.descendants(G, 0) | {0}


@pytest.mark.parametrize("seed", range(5))
def test_dijkstra_matches_networkx(seed):
    g, G = random_graph(80, 0.06, seed)
    dist, prev = dijkstra(g, 0)
    ref = nx.single_source_dijkstra_path_length(G, 0)
    for v in range(80):
        if v in ref:
            assert dist[v] == pytest.approx(ref[v])
            assert path_cost(g, path_to(prev, 0, v)) == pytest.approx(ref[v])
        else:
            assert dist[v] == INF


@pytest.mark.parametrize("seed", range(4))
def test_yen_matches_networkx(seed):
    g, G = random_graph(30, 0.15, seed)
    ours = yen_k_shortest(g, 0, 29, 6)
    ref = []
    for p in nx.shortest_simple_paths(G, 0, 29, weight="weight"):
        ref.append(nx.path_weight(G, p, "weight"))
        if len(ref) == 6:
            break
    assert [c for c, _ in ours] == pytest.approx(ref)
    assert len({tuple(p) for _, p in ours}) == len(ours)                 # distinct
    assert all(len(set(p)) == len(p) for _, p in ours)                    # loop-free


@pytest.mark.parametrize("seed", range(6))
def test_min_vertex_cut_matches_networkx(seed):
    g, G = random_graph(40, 0.08, seed, weights=False)
    if not nx.has_path(G, 0, 39) or G.has_edge(0, 39):
        pytest.skip("need a path with no direct edge")
    cost = {v: 1.0 for v in range(40)}
    value, cut = min_vertex_cut(g, 0, 39, cost)
    assert value == len(nx.minimum_node_cut(G, 0, 39))
    banned = set(cut)
    assert bfs(g, 0, banned)[39] == -1                                     # the cut really disconnects


def test_min_vertex_cut_respects_costs_and_unremovable_nodes():
    # 0 -> {1, 2} -> 3, plus 0 -> 4 -> 3 where 4 can't be removed: no finite cut
    g = Graph(5)
    for u, v in [(0, 1), (0, 2), (1, 3), (2, 3), (0, 4), (4, 3)]:
        g.add_edge(u, v)
    assert min_vertex_cut(g, 0, 3, {1: 1, 2: 1}) == (INF, set())
    # remove the unremovable route: cheapest cut is {1, 2}; making 1 expensive doesn't change that
    value, cut = min_vertex_cut(g, 0, 3, {1: 5, 2: 1}, banned={4})
    assert value == 6 and cut == {1, 2}


def test_dijkstra_most_likely_path():
    # weights are -ln(probability): the most likely path is the cheapest
    g = Graph(4)
    g.add_edge(0, 1, -math.log(0.9)); g.add_edge(1, 3, -math.log(0.9))   # 0.81
    g.add_edge(0, 2, -math.log(0.99)); g.add_edge(2, 3, -math.log(0.5))  # 0.495
    dist, prev = dijkstra(g, 0, 3)
    assert path_to(prev, 0, 3) == [0, 1, 3] and math.exp(-dist[3]) == pytest.approx(0.81)
