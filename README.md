# Attack Path Analyzer

**Which vulnerabilities should you patch first? Attack graphs built from real CVEs, compared with patching by CVSS score.**

Most organisations patch in order of CVSS score, or patch whatever CISA says is being exploited. Both treat vulnerabilities one at a time. Attackers don't: they chain a phishing email, a privilege escalation and a stored password into a path to the database. This project models those chains as a graph, finds the most likely attack paths and the *smallest* set of fixes that cuts all of them, and measures how far common patching strategies are from that optimum.

![Example attack graph report](docs/report.png)

## What it does

```text
$ apa analyze examples/agency.yaml

Most likely attack paths to a crown jewel:
 1. probability 72.9%
      - CVE-2021-44228 on web-portal:443   [Apache Log4j2 Remote Code Execution Vulnerability]
      - CVE-2022-22965 on finance-app:8080 [Spring Framework JDK 9+ Remote Code Execution Vulnerability]
      - CVE-2020-0618 on finance-db:80     [Microsoft SQL Server Reporting Services Remote Code Execution]
 ...
Smallest set of fixes that cuts every path (4):
   - CVE-2017-0199 on ws-helpdesk (phishing)
   - CVE-2017-11882 on ws-finance-1 (phishing)
   - CVE-2022-22965 on finance-app:8080
   - CVE-2022-30190 on ws-finance-2 (phishing)

Fixes needed to cut every path, by strategy:
   Highest CVSS first                         16
   Known-exploited (KEV) first, then CVSS     15
   Graph-aware greedy                         6
   Minimum cut (optimal)                      4
```

It also writes `results/report.html`, a single self-contained page with an interactive graph of the network (zoom, hover for CVE details), the top attack paths and the strategy comparison.

## Research questions

1. **How many fixes does each patching strategy need to cut every path to the crown jewels**, compared with the optimal?
2. **How quickly does each strategy reduce risk** in the first few fixes?
3. **How much effort goes to vulnerabilities no attack path uses?**
4. **What does network segmentation change?**
5. **How do the algorithms scale** with network size?

## How it works

**Real vulnerabilities.** `data/catalog.json` holds 32 real CVEs for common services (web apps, VPNs, SMB, RDP, domain controllers, databases, SSH, client software and privilege escalation), built by `tools/build_catalog.py` from the official CVE records (CVSS v3 vectors from the CVE Program and CISA's vulnrichment data) and CISA's Known Exploited Vulnerabilities (KEV) catalog.

**From CVSS vector to attack step** (`catalog.py`):

| CVSS metric | Meaning in the attack graph |
|---|---|
| Attack Vector N/A | exploitable over the network, if firewall rules allow it |
| Attack Vector L | needs a foothold on the host first (privilege escalation) |
| Privileges Required L/H | the attacker needs a domain account (a foothold on a domain-joined machine) |
| User Interaction R | delivered by phishing, succeeds at the click rate (default 20%) |
| Scope Changed, or a service running as admin | gives admin, otherwise user, on the target |
| Exploitability sub-score | probability of success: scaled to 0..0.9, halved if the CVE isn't in KEV |

A few published vectors contradict how a CVE is actually exploited. **Zerologon (CVE-2020-1472)** is the clearest example: its official record (scored by Microsoft) says CVSS **5.5**, local, account required, yet it is exploited over the network without credentials and gives domain admin (NVD scores it 10.0). The model follows real exploitation for these documented overrides, but CVSS-based strategies still see the published score, exactly as they would in practice.

**The attack graph** (`graph.py`). Nodes are footholds (user or admin on a host), vulnerabilities, stored admin credentials, domain admin and the crown jewels. Edges carry the probability of success; their weight is −ln(p), so the cheapest path is the most likely one. Vulnerabilities and stored credentials are the *fixable* nodes.

**Algorithms, written from scratch** (`algorithms.py`, each tested against networkx):

| Algorithm | Used for | Complexity |
|---|---|---|
| Binary heap | priority queue for Dijkstra | O(log n) per operation |
| Breadth-first search | which hosts and crown jewels an attacker can reach | O(V + E) |
| Dijkstra | the most likely attack path | O((V + E) log V) |
| Yen's k-shortest paths | the k most likely attack paths | O(k·V·(V + E) log V) |
| Dinic's max-flow on a node-split graph | the minimum set of fixes that disconnects the crown jewels (max-flow = min-cut) | O(V²E) |
| Binary search over a monotone predicate | how many fixes a strategy needs before the target is cut off | O(log n) reachability checks |

**Patching strategies compared** (`analysis.py`):

| Strategy | Rule |
|---|---|
| Highest CVSS first | the most common practice |
| Known-exploited (KEV) first, then CVSS | roughly CISA's Binding Operational Directive 22-01 |
| Graph-aware greedy | repeatedly fix the item on the current most likely path whose removal hurts the attacker most |
| Minimum cut | the provably smallest set of fixes that cuts every path |

**Experiments** (`generate.py`, `experiment.py`). Synthetic organisations of 50 to 400 hosts (DMZ, VPN, staff workstations, servers, databases, domain controllers) with a segmented firewall design, 30 random networks per size, each service vulnerable with probability 0.3 using real CVEs of the right kind. Strategies are compared twice: with stored credentials removable, and with **patches only** (the fair comparison, since CVSS can't rank a stored password).

## Results

<!-- results:start -->
_Generated by `apa report`._

![Fixes needed by strategy](results/figures/fixes_by_size.png)

### Patching strategies on generated networks

106 networks where an attacker could reach a crown jewel (14 more had no such path).

| Hosts | Fixes available | On an attack path | Highest CVSS first | Known-exploited (KEV) first, then CVSS | Graph-aware greedy | Minimum cut (optimal) |
|---:|---:|---:|---:|---:|---:|---:|
| 50 | 46 | 31 | 3 | 3 | 1 | 1 |
| 100 | 83 | 64 | 9 | 10 | 4 | 3 |
| 200 | 167 | 144 | 119 | 118 | 4 | 4 |
| 400 | 334 | 298 | 257 | 255 | 10 | 9 |

Median fixes needed to cut every path to the crown jewels.

| Strategy | x optimal (median, all sizes) | Effort wasted on fixes no attack path uses | Most likely path after 3 fixes (200 hosts) |
|---|---:|---:|---:|
| Highest CVSS first | 5.2x | 4% | 70% |
| Known-exploited (KEV) first, then CVSS | 5.8x | 4% | 70% |
| Graph-aware greedy | 1.2x | 0% | 29% |
| Minimum cut (optimal) | 1.0x | 0% | 29% |

### Patches only (fair comparison)

CVSS-based strategies can't rank stored credentials (they have no score), so here no strategy may remove them: every strategy can only patch CVEs.

| Hosts | Highest CVSS first | Known-exploited (KEV) first, then CVSS | Graph-aware greedy | Minimum cut (optimal) | Networks with no possible cut |
|---:|---:|---:|---:|---:|---:|
| 50 | 3 | 3 | 1 | 1 | 0 of 17 |
| 100 | 9 | 10 | 4 | 3 | 0 of 29 |
| 200 | 119 | 118 | 5 | 4 | 0 of 30 |
| 400 | 257 | 255 | 10 | 9 | 0 of 30 |

| Strategy | x optimal (median, all sizes) | Most likely path after 3 fixes (all sizes) |
|---|---:|---:|
| Highest CVSS first | 5.0x | 54% |
| Known-exploited (KEV) first, then CVSS | 5.0x | 54% |
| Graph-aware greedy | 1.2x | 31% |
| Minimum cut (optimal) | 1.0x | 29% |

### What segmentation buys (200 hosts)

| Network | Hosts an attacker can reach | Most likely attack path | Smallest fix set |
|---|---:|---:|---:|
| Segmented | 72% | 70% | 4 |
| Flat (internal zones fully open) | 72% | 78% | 4 |

### Algorithm scaling

| Hosts | Nodes | Edges | BFS | Dijkstra | Yen (k=5) | Min cut |
|---:|---:|---:|---:|---:|---:|---:|
| 100 | 293 | 474 | 0.0 ms | 0.1 ms | 0.8 ms | 0.6 ms |
| 200 | 581 | 1,000 | 0.1 ms | 0.7 ms | 4.7 ms | 1.4 ms |
| 400 | 1,163 | 2,050 | 0.2 ms | 1.7 ms | 2.0 ms | 4.9 ms |
| 800 | 2,261 | 3,941 | 0.4 ms | 3.6 ms | 3.7 ms | 7.7 ms |
| 1,600 | 4,571 | 7,978 | 0.7 ms | 7.8 ms | 9.0 ms | 20.4 ms |
| 3,200 | 9,077 | 15,725 | 3.2 ms | 18.8 ms | 12.5 ms | 39.4 ms |
| 6,400 | 18,175 | 31,542 | 3.6 ms | 14.5 ms | 24.4 ms | 62.9 ms |

<!-- results:end -->

### What the results show

- **Patching by CVSS needs several times more fixes than the optimal, and the gap grows with network size.** In small networks the cheapest cut usually runs through the databases' reporting-server bug (CVSS 9.8), which CVSS-first patches early anyway. In larger networks the cheapest cut moves to a few phishing entry points, Office bugs scored 7.8, so CVSS-first has to patch every server bug scored 8.8 to 10 before it reaches the ones that matter.
- **Graph-aware patching cuts risk fastest.** In 200-host networks, three graph-aware fixes brought the most likely attack path from about 70% to about 29%; three CVSS-ordered fixes barely moved it.
- **The greedy heuristic comes close to optimal** (about 1.2x the minimum cut) at a fraction of the reasoning: it only needs shortest-path searches.
- **Segmentation helped less than expected** in these networks, because once an attacker reaches a domain controller, domain admin rights reach every domain host regardless of zone rules. Protecting the path to domain admin matters as much as the firewall.
- **Everything runs in milliseconds**: a 6,400-host organisation (about 18,000 graph nodes) is analysed in well under a second.

## Run it (Windows PowerShell)

```powershell
cd C:\Projects\attack-path-analyzer
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest

apa analyze examples\agency.yaml        # then open results\report.html
apa experiment                           # about 10 seconds
apa bench
apa report                               # figures, results\summary.md, README results
```

To analyse your own network, copy `examples/agency.yaml` and describe your zones, firewall rules, hosts, services and their CVEs. `python tools/build_catalog.py` rebuilds the CVE catalog (add CVE IDs to its list first).

## Limitations

- **Probabilities are modelling assumptions.** They are derived from CVSS exploitability and KEV status, not measured. Rankings of strategies are more trustworthy than the absolute percentages.
- **The catalog is mostly known-exploited CVEs** (31 of 32 are in KEV), so "KEV first, then CVSS" behaves almost exactly like "CVSS first" here. Adding high-scoring CVEs that have never been exploited would test KEV prioritisation properly.
- **Synthetic networks.** The generator follows a common segmented design; real networks have more varied structure, more services per host and more credential reuse.
- **Simplifications.** One goal (any access to a crown jewel), each fix costs 1, and a foothold on any domain-joined host counts as having a domain account. Attack graphs with AND-conditions (e.g. MulVAL) model preconditions more precisely, at higher cost.

## Related work

- Sheyner, Haines, Jha, Lippmann and Wing, *Automated Generation and Analysis of Attack Graphs*, IEEE S&P 2002.
- Ou, Govindavajhala and Appel, *MulVAL: A Logic-based Network Security Analyzer*, USENIX Security 2005.
- Noel and Jajodia, *Managing Attack Graph Complexity Through Visual Hierarchical Aggregation*, VizSEC 2004.
- FIRST, *Common Vulnerability Scoring System v3.1 Specification*.
- CISA, *Binding Operational Directive 22-01: Reducing the Significant Risk of Known Exploited Vulnerabilities*, 2021.

Data: CVE records from the CVE Program; Known Exploited Vulnerabilities catalog from CISA. The interactive report bundles [vis-network](https://visjs.github.io/vis-network/) (Apache-2.0 or MIT).
