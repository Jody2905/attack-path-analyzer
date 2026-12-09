"""Checks on CVSS semantics, attack-graph construction and the analysis, using the example network."""
from pathlib import Path

import pytest
import yaml

from attackpath import analysis as A
from attackpath import graph, model
from attackpath.catalog import MAX_SUCCESS, NOT_IN_KEV_FACTOR, load_catalog
from attackpath.generate import generate

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "agency.yaml"


@pytest.fixture(scope="module")
def ag():
    return graph.build(model.load(EXAMPLE))


def labels(ag, nodes):
    return {ag.info[i].label for i in nodes}


def test_catalog_semantics():
    cat = load_catalog()
    log4j, zerologon, pwnkit, office = (cat[c] for c in ("CVE-2021-44228", "CVE-2020-1472", "CVE-2021-4034", "CVE-2017-11882"))
    assert log4j.remote and not log4j.needs_account and log4j.success_probability() == pytest.approx(MAX_SUCCESS)
    assert log4j.grants() == "admin"                         # scope changed
    # Zerologon: published vector says local / needs an account, but it's exploited remotely, unauthenticated
    assert zerologon.cvss_score == 5.5 and zerologon.remote and not zerologon.needs_account
    assert zerologon.grants() == "admin"
    assert not pwnkit.remote and pwnkit.grants() == "admin"  # local privilege escalation
    assert not office.remote and office.grants() == "user"   # runs as the user who opened it
    regresshion = cat["CVE-2024-6387"]
    assert not regresshion.kev
    assert regresshion.success_probability() == pytest.approx(MAX_SUCCESS * regresshion.exploitability * NOT_IN_KEV_FACTOR)


def test_example_paths_and_cut(ag):
    assert A.reachable(ag)
    paths = A.top_paths(ag, 5)
    assert paths[0].probability == pytest.approx(0.9 ** 3)  # three exploits that each succeed 90% of the time
    value, cut = A.minimum_fix_set(ag)
    assert value == 4
    assert "CVE-2022-22965 on finance-app:8080" in labels(ag, cut)
    assert all(ag.info[i].fixable for i in cut)


def test_unpatchable_is_never_suggested(ag):
    rdp = ag.index[("vuln", "jump-host", 3389, "CVE-2019-0708")]
    assert not ag.info[rdp].fixable
    for key in A.STRATEGIES:
        assert rdp not in A.STRATEGIES[key][1](ag)


def test_strategy_ranking_on_example(ag):
    res = A.compare_strategies(ag)
    need = {k: v["fixes_needed"] for k, v in res.items()}
    assert need["mincut"] == 4
    assert need["mincut"] <= need["greedy"] <= need["cvss"]
    for v in res.values():
        assert v["curve"][0] == pytest.approx(0.9 ** 3)
        assert all(a >= b - 1e-12 for a, b in zip(v["curve"], v["curve"][1:]))   # risk never goes up


def test_fixes_to_disconnect_matches_linear_scan(ag):
    order = A.order_cvss(ag)
    linear = next(k for k in range(len(order) + 1) if not A.reachable(ag, frozenset(order[:k])))
    assert A.fixes_to_disconnect(ag, order) == linear


def test_firewall_rules_matter():
    d = yaml.safe_load(EXAMPLE.read_text())
    d["rules"] = [r for r in d["rules"] if not (r["from"] == "dmz" and r["to"] == "servers")]
    ag2 = graph.build(model.from_dict(d))
    for p in A.top_paths(ag2, 5):
        assert not any(s.label.startswith("CVE-2021-44228 on web-portal") for s in p.steps)


def test_validation_catches_mistakes():
    d = yaml.safe_load(EXAMPLE.read_text())
    d["hosts"][0]["services"][0]["cves"] = ["CVE-1999-0001"]
    with pytest.raises(ValueError, match="not in data/catalog.json"):
        model.from_dict(d)


def test_generator_is_deterministic():
    a, b = graph.build(generate(120, 3)), graph.build(generate(120, 3))
    assert (a.g.n, a.g.m, len(a.fixes())) == (b.g.n, b.g.m, len(b.fixes()))
    assert graph.build(generate(120, 4)).g.m != a.g.m
