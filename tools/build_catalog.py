"""Build data/catalog.json: real CVEs for the services in our network models.

For each CVE below it downloads the official CVE record (CVE Program, cvelistV5 on GitHub)
and takes its CVSS v3 vector (from the CNA, or else CISA's "vulnrichment" ADP container),
then checks CISA's Known Exploited Vulnerabilities (KEV) catalog.

The *kind* says which service a CVE applies to in our models (web app, VPN, SMB, ...).
That mapping is ours; everything else comes from the official records.

    python tools/build_catalog.py
"""
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

CVE_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{cve}.json"
KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"

KINDS = {
    "web_app": ["CVE-2021-44228", "CVE-2022-22965", "CVE-2022-26134", "CVE-2023-34362", "CVE-2017-5638",
                "CVE-2014-6271", "CVE-2021-34473", "CVE-2019-19781", "CVE-2021-41773", "CVE-2023-22515"],
    "vpn": ["CVE-2018-13379", "CVE-2019-11510", "CVE-2023-46805", "CVE-2024-21762"],
    "rdp": ["CVE-2019-0708"],
    "smb": ["CVE-2017-0144", "CVE-2020-0796"],
    "domain_controller": ["CVE-2020-1472", "CVE-2021-34527", "CVE-2021-42278"],
    "database": ["CVE-2020-0618", "CVE-2012-2122", "CVE-2019-9193"],
    "ssh": ["CVE-2024-6387"],
    "linux_lpe": ["CVE-2021-4034", "CVE-2016-5195", "CVE-2022-0847", "CVE-2021-3156"],
    "windows_lpe": ["CVE-2021-1732", "CVE-2021-36934", "CVE-2020-0787"],
    "client": ["CVE-2017-11882", "CVE-2022-30190", "CVE-2017-0199"],
}


def get_json(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.load(r)


def cvss_from(record):
    containers = record["containers"]
    sources = [("CNA", containers["cna"])] + [
        (a.get("providerMetadata", {}).get("shortName", "ADP"), a) for a in containers.get("adp", [])
    ]
    for name, c in sources:
        for m in c.get("metrics", []):
            for key in ("cvssV3_1", "cvssV3_0"):
                if key in m:
                    return m[key]["vectorString"], float(m[key]["baseScore"]), name
    return None, None, None


def main():
    out = Path(__file__).resolve().parent.parent / "data" / "catalog.json"
    kev = {v["cveID"]: v for v in get_json(KEV_URL)["vulnerabilities"]}
    entries, skipped = [], []
    for kind, ids in KINDS.items():
        for cve in ids:
            year, num = cve.split("-")[1], int(cve.split("-")[2])
            try:
                rec = get_json(CVE_URL.format(year=year, bucket=num // 1000, cve=cve))
            except Exception as e:  # noqa: BLE001
                skipped.append((cve, f"download failed: {e}"))
                continue
            vector, score, source = cvss_from(rec)
            if not vector:
                skipped.append((cve, "no CVSS v3 vector"))
                continue
            cna = rec["containers"]["cna"]
            aff = (cna.get("affected") or [{}])[0]
            k = kev.get(cve)
            entries.append({
                "cve_id": cve, "kind": kind,
                "vendor": (k or {}).get("vendorProject") or aff.get("vendor", "n/a"),
                "product": (k or {}).get("product") or aff.get("product", "n/a"),
                "name": (k or {}).get("vulnerabilityName") or (cna.get("title") or ""),
                "cvss_vector": vector, "cvss_score": score, "cvss_source": source,
                "kev": k is not None, "kev_date_added": (k or {}).get("dateAdded"),
                "ransomware": (k or {}).get("knownRansomwareCampaignUse") == "Known",
            })
            print(f"{cve:16s} {kind:18s} {score:4.1f} {vector:46s} KEV={'yes' if k else 'no '}")
    out.write_text(json.dumps({
        "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sources": {"cve": CVE_URL, "kev": KEV_URL},
        "attribution": "CVE records from the CVE Program; KEV catalog from CISA.",
        "entries": entries,
    }, indent=2))
    print(f"\n{len(entries)} CVEs written to {out}")
    for cve, why in skipped:
        print(f"skipped {cve}: {why}", file=sys.stderr)


if __name__ == "__main__":
    main()
