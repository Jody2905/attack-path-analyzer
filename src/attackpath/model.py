"""The network description: zones, hosts, services, firewall rules and stored credentials.

Networks are written in YAML (see examples/agency.yaml):

    zones: [internet, dmz, users, servers, data, mgmt]
    rules:                      # which zone may open connections to which ports in another zone
      - {from: internet, to: dmz, ports: [80, 443]}
      - {from: users, to: servers, ports: any}
    hosts:
      - name: web-portal
        zone: dmz
        os: linux                # linux | windows
        domain: false            # joined to the Windows domain?
        services:
          - {name: portal, port: 443, cves: [CVE-2021-44228]}
        local_cves: [CVE-2021-4034]   # privilege escalation bugs on the host
        email: false             # do users here read email (phishing target)?
        client_cves: []          # bugs in programs users open (Office, ...)
        crown_jewel: false
        stored_admin_credentials: [file-server]   # admin passwords cached here, usable on these hosts
        unpatchable: [CVE-...]   # can't be fixed (legacy system); the analysis won't suggest them
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .catalog import Vuln, load_catalog


@dataclass
class Service:
    name: str
    port: int
    cves: list[str]
    runs_as: str = "user"


@dataclass
class Host:
    name: str
    zone: str
    os: str = "linux"
    domain: bool = False
    services: list[Service] = field(default_factory=list)
    local_cves: list[str] = field(default_factory=list)
    email: bool = False
    client_cves: list[str] = field(default_factory=list)
    crown_jewel: bool = False
    stored_admin_credentials: list[str] = field(default_factory=list)
    unpatchable: list[str] = field(default_factory=list)
    domain_controller: bool = False


@dataclass
class Rule:
    src: str
    dst: str
    ports: set[int] | None   # None = any port


@dataclass
class Network:
    name: str
    zones: list[str]
    rules: list[Rule]
    hosts: dict[str, Host]
    catalog: dict[str, Vuln]
    attacker_zone: str = "internet"
    phishing_click_rate: float = 0.2

    def allows(self, src_zone: str, dst_zone: str, port: int) -> bool:
        if src_zone == dst_zone and src_zone != self.attacker_zone:
            return True   # hosts in the same internal zone can talk to each other
        return any(r.src == src_zone and r.dst == dst_zone and (r.ports is None or port in r.ports)
                   for r in self.rules)

    def vuln(self, cve: str) -> Vuln:
        return self.catalog[cve]


def _ports(value) -> set[int] | None:
    if value in (None, "any", "*"):
        return None
    return {int(p) for p in (value if isinstance(value, list) else [value])}


def from_dict(d: dict, catalog: dict[str, Vuln] | None = None) -> Network:
    catalog = catalog or load_catalog()
    zones = list(d["zones"])
    rules = [Rule(r["from"], r["to"], _ports(r.get("ports", "any"))) for r in d.get("rules", [])]
    hosts: dict[str, Host] = {}
    for h in d["hosts"]:
        services = [Service(s["name"], int(s["port"]), list(s.get("cves", [])), s.get("runs_as", "user"))
                    for s in h.get("services", [])]
        host = Host(
            name=h["name"], zone=h["zone"], os=h.get("os", "linux"), domain=bool(h.get("domain", False)),
            services=services, local_cves=list(h.get("local_cves", [])), email=bool(h.get("email", False)),
            client_cves=list(h.get("client_cves", [])), crown_jewel=bool(h.get("crown_jewel", False)),
            stored_admin_credentials=list(h.get("stored_admin_credentials", [])),
            unpatchable=list(h.get("unpatchable", [])), domain_controller=bool(h.get("domain_controller", False)),
        )
        if host.name in hosts:
            raise ValueError(f"host {host.name!r} is defined twice")
        hosts[host.name] = host
    net = Network(d.get("name", "network"), zones, rules, hosts, catalog,
                  d.get("attacker_zone", "internet"), float(d.get("phishing_click_rate", 0.2)))
    validate(net)
    return net


def load(path: str | Path, catalog: dict[str, Vuln] | None = None) -> Network:
    d = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    d.setdefault("name", Path(path).stem)
    return from_dict(d, catalog)


def validate(net: Network) -> None:
    problems = []
    zones = set(net.zones)
    if net.attacker_zone not in zones:
        problems.append(f"attacker zone {net.attacker_zone!r} is not in zones")
    for r in net.rules:
        for z in (r.src, r.dst):
            if z not in zones:
                problems.append(f"rule uses unknown zone {z!r}")
    for h in net.hosts.values():
        if h.zone not in zones:
            problems.append(f"{h.name}: unknown zone {h.zone!r}")
        cves = [c for s in h.services for c in s.cves] + h.local_cves + h.client_cves
        for c in cves:
            if c not in net.catalog:
                problems.append(f"{h.name}: {c} is not in data/catalog.json (add it to tools/build_catalog.py)")
        for t in h.stored_admin_credentials:
            if t not in net.hosts:
                problems.append(f"{h.name}: stored credentials for unknown host {t!r}")
    if not any(h.crown_jewel for h in net.hosts.values()):
        problems.append("no host is marked crown_jewel: true")
    if problems:
        raise ValueError("network description has problems:\n  " + "\n  ".join(problems))
