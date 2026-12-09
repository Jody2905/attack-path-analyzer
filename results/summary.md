# Results

## Patching strategies on generated networks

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

## Patches only (fair comparison)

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

## What segmentation buys (200 hosts)

| Network | Hosts an attacker can reach | Most likely attack path | Smallest fix set |
|---|---:|---:|---:|
| Segmented | 72% | 70% | 4 |
| Flat (internal zones fully open) | 72% | 78% | 4 |

## Algorithm scaling

| Hosts | Nodes | Edges | BFS | Dijkstra | Yen (k=5) | Min cut |
|---:|---:|---:|---:|---:|---:|---:|
| 100 | 293 | 474 | 0.0 ms | 0.1 ms | 0.8 ms | 0.6 ms |
| 200 | 581 | 1,000 | 0.1 ms | 0.7 ms | 4.7 ms | 1.4 ms |
| 400 | 1,163 | 2,050 | 0.2 ms | 1.7 ms | 2.0 ms | 4.9 ms |
| 800 | 2,261 | 3,941 | 0.4 ms | 3.6 ms | 3.7 ms | 7.7 ms |
| 1,600 | 4,571 | 7,978 | 0.7 ms | 7.8 ms | 9.0 ms | 20.4 ms |
| 3,200 | 9,077 | 15,725 | 3.2 ms | 18.8 ms | 12.5 ms | 39.4 ms |
| 6,400 | 18,175 | 31,542 | 3.6 ms | 14.5 ms | 24.4 ms | 62.9 ms |
