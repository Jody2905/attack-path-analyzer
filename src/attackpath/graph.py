"""Turn a network description into an attack graph.

Nodes
-----
start                  the attacker, on the internet (or attacker_zone)
priv(host, level)      attacker controls `host` as an ordinary user, or as admin
zone(zone, domain)     "can send traffic from inside `zone`": reached from any foothold there.
                       Two per zone: with and without a domain account (needed for PR:L bugs).
vuln(host, port, cve)  a vulnerable service / program on a host   <- FIXABLE (patch it)
cred(src -> dst)       admin credentials stored on src that work on dst  <- FIXABLE (remove them)
domain_admin           attacker controls the Windows domain
goal                   attacker reached a crown-jewel host

Edges and their probability of success (weight = -ln p, so the cheapest path is the most likely one)
--------------------------------------------------------------------------------------------
start or zone(Z)  -> vuln(T, port, cve)   if firewall rules let Z reach T on that port
                                          (and Z is a domain foothold, if the bug needs an account)
                                          p = CVE success probability (catalog.py)
start -> vuln(T, email, client cve)       phishing; p = success probability x click rate
priv(H, user) -> vuln(H, local cve)       privilege escalation bug on the same host
vuln(T, ...) -> priv(T, level)            level from the CVE (user or admin), p = 1
priv(H, admin) -> priv(H, user)           p = 1
priv(H, user) -> zone(H.zone, H.domain)   p = 1 (and domain foothold -> plain zone node)
priv(H, admin) -> cred(H -> T) -> priv(T, admin)   if H's zone can reach T on an admin port
priv(DC, admin) -> domain_admin -> priv(X, admin)  for every domain host X the DC's zone can reach
priv(crown jewel, user) -> goal
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

from .algorithms import Graph
from .model import Network

ADMIN_PORTS = (22, 445, 3389, 5985, 1433)


@dataclass
class NodeInfo:
    kind: str                    # start | goal | priv | zone | vuln | cred | domain_admin
    label: str
    host: str | None = None
    level: str | None = None
    cve: str | None = None
    port: int | None = None
    zone: str | None = None
    fixable: bool = False
    cvss: float | None = None
    kev: bool = False
    detail: str = ""


@dataclass
class AttackGraph:
    net: Network
    g: Graph = field(default_factory=Graph)
    info: list[NodeInfo] = field(default_factory=list)
    index: dict[tuple, int] = field(default_factory=dict)
    prob: dict[tuple[int, int], float] = field(default_factory=dict)

    def node(self, key: tuple, info: NodeInfo) -> int:
        if key not in self.index:
            self.index[key] = self.g.add_node()
            self.info.append(info)
        return self.index[key]

    def edge(self, u: int, v: int, p: float = 1.0) -> None:
        p = max(min(p, 1.0), 1e-9)
        if (u, v) in self.prob:
            if p <= self.prob[(u, v)]:
                return
            # keep the most likely version of a duplicated edge
            self.g.adj[u] = [(x, w) for x, w in self.g.adj[u] if x != v]
        self.prob[(u, v)] = p
        self.g.add_edge(u, v, -math.log(p))

    @property
    def start(self) -> int:
        return self.index[("start",)]

    @property
    def goal(self) -> int:
        return self.index[("goal",)]

    def fixes(self) -> list[int]:
        return [i for i, n in enumerate(self.info) if n.fixable]

    def path_probability(self, path: list[int]) -> float:
        p = 1.0
        for u, v in zip(path, path[1:]):
            p *= self.prob[(u, v)]
        return p


def build(net: Network) -> AttackGraph:
    ag = AttackGraph(net)
    start = ag.node(("start",), NodeInfo("start", f"Attacker ({net.attacker_zone})", zone=net.attacker_zone))
    goal = ag.node(("goal",), NodeInfo("goal", "Crown jewel reached"))

    def priv(h, level):
        return ag.node(("priv", h, level), NodeInfo("priv", f"{level} on {h}", host=h, level=level,
                                                    zone=net.hosts[h].zone))

    def zone(z, domain):
        tag = " (domain account)" if domain else ""
        return ag.node(("zone", z, domain), NodeInfo("zone", f"foothold in {z}{tag}", zone=z))

    # footholds: admin implies user; a user foothold lets you send traffic from that zone
    for h in net.hosts.values():
        u, a = priv(h.name, "user"), priv(h.name, "admin")
        ag.edge(a, u)
        ag.edge(u, zone(h.zone, h.domain))
        if h.domain:
            ag.edge(zone(h.zone, True), zone(h.zone, False))
        if h.crown_jewel:
            ag.edge(u, goal)

    zones_with_footholds = {(h.zone, h.domain) for h in net.hosts.values()}

    def sources_for(target_zone: str, port: int, needs_account: bool):
        if not needs_account and net.allows(net.attacker_zone, target_zone, port):
            yield start
        for z, dom in zones_with_footholds:
            if (dom or not needs_account) and net.allows(z, target_zone, port):
                yield zone(z, dom)

    # remotely exploitable services
    for h in net.hosts.values():
        for s in h.services:
            for cve in s.cves:
                v = net.vuln(cve)
                if not v.remote:
                    continue
                vn = ag.node(("vuln", h.name, s.port, cve), NodeInfo(
                    "vuln", f"{cve} on {h.name}:{s.port}", host=h.name, cve=cve, port=s.port, zone=h.zone,
                    fixable=cve not in h.unpatchable, cvss=v.cvss_score, kev=v.kev,
                    detail=f"{v.name or v.product} ({s.name})"))
                for src in sources_for(h.zone, s.port, v.needs_account):
                    ag.edge(src, vn, v.success_probability())
                ag.edge(vn, priv(h.name, v.grants(s.runs_as)))
                if h.domain_controller:
                    pass   # admin on a DC is handled below

        # local privilege escalation
        for cve in h.local_cves:
            v = net.vuln(cve)
            vn = ag.node(("vuln", h.name, "local", cve), NodeInfo(
                "vuln", f"{cve} on {h.name} (local)", host=h.name, cve=cve, zone=h.zone,
                fixable=cve not in h.unpatchable, cvss=v.cvss_score, kev=v.kev, detail=v.name or v.product))
            ag.edge(priv(h.name, "user"), vn, v.success_probability())
            ag.edge(vn, priv(h.name, "admin"))

        # phishing: a malicious attachment exploiting a program users open
        if h.email:
            for cve in h.client_cves:
                v = net.vuln(cve)
                vn = ag.node(("vuln", h.name, "email", cve), NodeInfo(
                    "vuln", f"{cve} on {h.name} (phishing)", host=h.name, cve=cve, zone=h.zone,
                    fixable=cve not in h.unpatchable, cvss=v.cvss_score, kev=v.kev,
                    detail=f"{v.name or v.product}, opened from a phishing email"))
                ag.edge(start, vn, v.success_probability() * net.phishing_click_rate)
                ag.edge(vn, priv(h.name, "user"))

        # stored admin credentials
        for t in h.stored_admin_credentials:
            target = net.hosts[t]
            if any(net.allows(h.zone, target.zone, p) for p in ADMIN_PORTS) or h.zone == target.zone:
                cn = ag.node(("cred", h.name, t), NodeInfo(
                    "cred", f"admin credentials for {t} stored on {h.name}", host=h.name, zone=h.zone,
                    fixable=True, detail=f"remove or vault the {t} admin password on {h.name}"))
                ag.edge(priv(h.name, "admin"), cn)
                ag.edge(cn, priv(t, "admin"))

    # domain controllers: admin there means admin on every domain host it can manage
    dcs = [h for h in net.hosts.values() if h.domain_controller]
    if dcs:
        da = ag.node(("domain_admin",), NodeInfo("domain_admin", "Domain admin"))
        for dc in dcs:
            ag.edge(priv(dc.name, "admin"), da)
        for x in net.hosts.values():
            if x.domain and any(any(net.allows(dc.zone, x.zone, p) for p in ADMIN_PORTS) or dc.zone == x.zone
                                for dc in dcs):
                ag.edge(da, priv(x.name, "admin"))
    return ag
