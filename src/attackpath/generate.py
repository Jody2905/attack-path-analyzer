"""Generate realistic synthetic organisation networks for experiments.

Layout (proportions of hosts): DMZ web servers ~5%, one VPN gateway, staff workstations ~55%,
internal servers ~25%, databases ~5% (the crown jewels), 1-3 domain controllers.
Firewall rules follow a common segmented design (see SEGMENTED_RULES); `flat=True` lets every
internal zone reach every other on any port, to measure what segmentation buys.

Every service is vulnerable with probability `vuln_rate`, using a random real CVE of the right
kind from data/catalog.json; workstations get phishing-exploitable client bugs, hosts get local
privilege-escalation bugs, some helpdesk machines and servers store admin credentials, and a few
vulnerabilities are marked unpatchable (legacy systems).
"""
from __future__ import annotations

import random

from .catalog import Vuln, by_kind, load_catalog
from .model import Network, from_dict

SEGMENTED_RULES = [
    {"from": "internet", "to": "dmz", "ports": [80, 443, 25]},
    {"from": "internet", "to": "vpn", "ports": [443]},
    {"from": "vpn", "to": "users", "ports": "any"},
    {"from": "dmz", "to": "servers", "ports": [8080]},
    {"from": "users", "to": "servers", "ports": [445, 3389, 8080, 22]},
    {"from": "users", "to": "mgmt", "ports": [445, 135, 389, 88]},
    {"from": "servers", "to": "mgmt", "ports": [445, 135, 389, 88]},
    {"from": "servers", "to": "data", "ports": [1433, 80]},
    {"from": "mgmt", "to": "data", "ports": "any"},
    {"from": "mgmt", "to": "servers", "ports": "any"},
    {"from": "mgmt", "to": "users", "ports": "any"},
]
INTERNAL = ["dmz", "vpn", "users", "servers", "data", "mgmt"]


def generate(n_hosts: int, seed: int, vuln_rate: float = 0.3, flat: bool = False,
             catalog: dict[str, Vuln] | None = None) -> Network:
    rng = random.Random(seed)
    catalog = catalog or load_catalog()
    kinds = by_kind(catalog)

    def maybe(kind: str, rate: float = vuln_rate) -> list[str]:
        return [rng.choice(kinds[kind]).cve_id] if kinds.get(kind) and rng.random() < rate else []

    n_dmz = max(2, round(n_hosts * 0.05))
    n_data = max(1, round(n_hosts * 0.05))
    n_dc = min(3, max(1, n_hosts // 100))
    n_srv = max(2, round(n_hosts * 0.25))
    n_ws = max(3, n_hosts - n_dmz - n_data - n_dc - n_srv - 1)

    hosts: list[dict] = []
    for i in range(n_dmz):
        os_ = rng.choice(["linux", "linux", "windows"])
        hosts.append({"name": f"dmz-web-{i}", "zone": "dmz", "os": os_,
                      "services": [{"name": "web app", "port": 443, "cves": maybe("web_app")}],
                      "local_cves": maybe("linux_lpe" if os_ == "linux" else "windows_lpe", 0.3)})
    hosts.append({"name": "vpn-gw", "zone": "vpn", "os": "linux",
                  "services": [{"name": "SSL VPN", "port": 443, "cves": maybe("vpn")}]})

    servers = []
    for i in range(n_srv):
        role = rng.choice(["file", "app", "app", "rdp", "linux"])
        if role == "file":
            h = {"name": f"srv-file-{i}", "os": "windows",
                 "services": [{"name": "SMB", "port": 445, "cves": maybe("smb")}], "local_cves": maybe("windows_lpe", 0.3)}
        elif role == "rdp":
            h = {"name": f"srv-rdp-{i}", "os": "windows",
                 "services": [{"name": "RDP", "port": 3389, "cves": maybe("rdp")}], "local_cves": maybe("windows_lpe", 0.3)}
        elif role == "app":
            h = {"name": f"srv-app-{i}", "os": "linux",
                 "services": [{"name": "app API", "port": 8080, "cves": maybe("web_app")}], "local_cves": maybe("linux_lpe", 0.3)}
        else:
            h = {"name": f"srv-linux-{i}", "os": "linux",
                 "services": [{"name": "SSH", "port": 22, "cves": maybe("ssh", vuln_rate / 2)}], "local_cves": maybe("linux_lpe", 0.3)}
        h.update({"zone": "servers", "domain": rng.random() < 0.85})
        servers.append(h)

    data = [{"name": f"db-{i}", "zone": "data", "os": "windows", "domain": True, "crown_jewel": True,
             "services": [{"name": "SQL Server Reporting Services", "port": 80, "cves": maybe("database")},
                          {"name": "SQL Server", "port": 1433, "cves": []}]} for i in range(n_data)]
    dcs = [{"name": f"dc-{i}", "zone": "mgmt", "os": "windows", "domain": True, "domain_controller": True,
            "services": [{"name": "Netlogon", "port": 135, "cves": maybe("domain_controller", vuln_rate / 2)},
                         {"name": "Print Spooler", "port": 445, "cves": maybe("domain_controller", vuln_rate / 2)}]}
           for i in range(n_dc)]
    workstations = [{"name": f"ws-{i}", "zone": "users", "os": "windows", "domain": True, "email": True,
                     "client_cves": maybe("client", 0.5), "local_cves": maybe("windows_lpe", 0.3)} for i in range(n_ws)]

    # stored admin credentials: some helpdesk workstations and servers cache admin logins
    for ws in workstations:
        if rng.random() < 0.08:
            ws["stored_admin_credentials"] = [s["name"] for s in rng.sample(servers, k=min(len(servers), rng.randint(1, 3)))]
    for s in servers:
        if rng.random() < 0.12:
            pool = data + [x for x in servers if x is not s]
            s["stored_admin_credentials"] = [rng.choice(pool)["name"]]

    # a few vulnerabilities can't be patched (legacy systems)
    for h in servers + data:
        cves = [c for svc in h["services"] for c in svc["cves"]]
        if cves and rng.random() < 0.05:
            h["unpatchable"] = cves[:1]

    hosts += servers + data + dcs + workstations
    rules = SEGMENTED_RULES if not flat else (
        SEGMENTED_RULES[:2] + [{"from": a, "to": b, "ports": "any"} for a in INTERNAL for b in INTERNAL if a != b])
    return from_dict({"name": f"generated-{n_hosts}-{seed}{'-flat' if flat else ''}",
                      "zones": ["internet"] + INTERNAL, "rules": rules, "hosts": hosts}, catalog)
