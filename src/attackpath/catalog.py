"""Real vulnerabilities and what they let an attacker do.

data/catalog.json holds real CVEs with their official CVSS v3 vectors and CISA KEV
status (built by tools/build_catalog.py). This module turns a CVSS vector into the
three things the attack graph needs:

* how it is reached     - over the network (AV:N/A) or only from a foothold on the host (AV:L)
* what it requires      - no account (PR:N) or a domain account (PR:L/H), a user to click (UI:R)
* how likely it is to work - the CVSS exploitability sub-score scaled to 0..1, times 0.9
                          (nothing always works), halved if the CVE has never been seen
                          exploited in the wild (not in KEV). These are modelling assumptions,
                          set in MAX_SUCCESS and NOT_IN_KEV_FACTOR below.

The `kind` field (web_app, smb, linux_lpe, ...) says which service a CVE belongs to.

OVERRIDES fixes the few cases where the published vector contradicts how a CVE is
actually exploited. The CVSS *score* is never changed, so "patch by CVSS" strategies
still see the published number.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

CATALOG_FILE = Path(__file__).resolve().parents[2] / "data" / "catalog.json"

# CVSS v3.1 exploitability weights (FIRST specification, section 7.4)
AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}     # when scope is changed
UI = {"N": 0.85, "R": 0.62}
MAX_EXPLOITABILITY = 8.22 * 0.85 * 0.77 * 0.85 * 0.85

MAX_SUCCESS = 0.9         # even the easiest exploit fails sometimes (patched by accident, crashes, EDR)
NOT_IN_KEV_FACTOR = 0.5   # never seen exploited in the wild: assume half as likely to succeed

OVERRIDES = {
    # Microsoft's CNA vector rates Zerologon AV:L/PR:L (5.5), but it is exploited unauthenticated
    # over Netlogon RPC and gives domain admin; NVD scores it 10.0. Model what attackers do.
    "CVE-2020-1472": {"AV": "N", "PR": "N", "grants": "admin"},
    # EternalBlue is exploited without credentials (WannaCry, NotPetya), despite PR:L in the record.
    "CVE-2017-0144": {"PR": "N"},
}

LOCAL_KINDS = {"linux_lpe", "windows_lpe"}       # privilege escalation from a user foothold
CLIENT_KINDS = {"client"}                        # delivered by email, runs when a user opens it
ADMIN_KINDS = {"smb", "rdp", "domain_controller"}  # these services run with full privileges


@dataclass(frozen=True)
class Vuln:
    cve_id: str
    kind: str
    product: str
    name: str
    cvss_vector: str
    cvss_score: float
    kev: bool
    ransomware: bool

    @property
    def metrics(self) -> dict[str, str]:
        m = dict(part.split(":", 1) for part in self.cvss_vector.split("/")[1:] if ":" in part)
        m.update({k: v for k, v in OVERRIDES.get(self.cve_id, {}).items() if k != "grants"})
        return m

    @property
    def remote(self) -> bool:
        return self.kind not in LOCAL_KINDS | CLIENT_KINDS and self.metrics.get("AV") in ("N", "A")

    @property
    def needs_account(self) -> bool:
        return self.metrics.get("PR") in ("L", "H") and self.kind not in LOCAL_KINDS

    @property
    def exploitability(self) -> float:
        """CVSS exploitability sub-score scaled to 0..1."""
        m = self.metrics
        pr = (PR_C if m.get("S") == "C" else PR_U)[m.get("PR", "N")]
        e = 8.22 * AV[m.get("AV", "N")] * AC[m.get("AC", "L")] * pr * UI[m.get("UI", "N")]
        return min(e / MAX_EXPLOITABILITY, 1.0)

    def success_probability(self) -> float:
        return MAX_SUCCESS * self.exploitability * (1.0 if self.kev else NOT_IN_KEV_FACTOR)

    def grants(self, runs_as: str = "user") -> str:
        """Privilege gained on the target host: 'user' or 'admin'."""
        if self.cve_id in OVERRIDES and "grants" in OVERRIDES[self.cve_id]:
            return OVERRIDES[self.cve_id]["grants"]
        if self.kind in LOCAL_KINDS or self.kind in ADMIN_KINDS:
            return "admin"
        if self.kind in CLIENT_KINDS:
            return "user"
        m = self.metrics
        if m.get("S") == "C" or runs_as == "admin":
            return "admin"
        return "user"


@lru_cache(maxsize=4)
def load_catalog(path: str | None = None) -> dict[str, Vuln]:
    data = json.loads(Path(path or CATALOG_FILE).read_text(encoding="utf-8"))
    return {
        e["cve_id"]: Vuln(e["cve_id"], e["kind"], e["product"], e["name"], e["cvss_vector"],
                          float(e["cvss_score"]), bool(e["kev"]), bool(e.get("ransomware", False)))
        for e in data["entries"]
    }


def by_kind(catalog: dict[str, Vuln]) -> dict[str, list[Vuln]]:
    out: dict[str, list[Vuln]] = {}
    for v in catalog.values():
        out.setdefault(v.kind, []).append(v)
    return out
