#!/usr/bin/env python3
"""Build data/cve_seed.json from the NVD CVE API (authentic CVE data).

Produces ~50 records with a compact schema for the demo:
  cve_id, published, cvss_score, cvss_severity, cvss_vector, description

Includes a few well-known CVEs (Log4Shell, Spring4Shell, etc.) plus recent
CRITICAL CVEs to fill to 50. This is a point-in-time SNAPSHOT; the production
path would query NVD live or use a Knowledge Base.

Usage: python scripts/build_cve_seed.py
NVD rate limits unauthenticated callers (~5 req / 30s); this script is polite.
"""
import json
import time
import urllib.parse
import urllib.request
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "services" / "cve_seeder" / "cve_seed.json"
BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
HEADERS = {"User-Agent": "agentcore-observability-demo-seed/1.0"}

FAMOUS = [
    "CVE-2021-44228",  # Log4Shell
    "CVE-2022-22965",  # Spring4Shell
    "CVE-2014-0160",   # Heartbleed
    "CVE-2017-0144",   # EternalBlue
    "CVE-2014-6271",   # Shellshock
    "CVE-2017-5638",   # Apache Struts (Equifax)
    "CVE-2019-0708",   # BlueKeep
    "CVE-2021-34527",  # PrintNightmare
]


def _get(url: str) -> dict:
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def _pick_cvss(metrics: dict) -> tuple:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            data = metrics[key][0]["cvssData"]
            severity = (
                metrics[key][0].get("baseSeverity")
                or data.get("baseSeverity")
                or ""
            )
            return data.get("baseScore"), severity, data.get("vectorString", "")
    return None, "", ""


def _to_record(cve: dict) -> dict:
    descs = cve.get("descriptions", [])
    english = next((d["value"] for d in descs if d.get("lang") == "en"), "")
    score, severity, vector = _pick_cvss(cve.get("metrics", {}))
    return {
        "cve_id": cve["id"],
        "published": cve.get("published", ""),
        "cvss_score": score,
        "cvss_severity": severity,
        "cvss_vector": vector,
        "description": english[:1000],
    }


def fetch_by_id(cve_id: str) -> dict | None:
    url = f"{BASE}?cveId={urllib.parse.quote(cve_id)}"
    data = _get(url)
    vulns = data.get("vulnerabilities", [])
    return _to_record(vulns[0]["cve"]) if vulns else None


def fetch_critical(count: int) -> list:
    url = f"{BASE}?cvssV3Severity=CRITICAL&resultsPerPage={count}&startIndex=0"
    data = _get(url)
    return [_to_record(v["cve"]) for v in data.get("vulnerabilities", [])]


def main():
    records = {}

    # Fetch the recognizable CVEs FIRST so they are guaranteed to survive the
    # final slice to 50 (dict preserves insertion order).
    for cid in FAMOUS:
        try:
            rec = fetch_by_id(cid)
            if rec:
                records[rec["cve_id"]] = rec
            time.sleep(6)  # stay under the unauthenticated rate limit
        except Exception as exc:  # noqa: BLE001
            print(f"warning: could not fetch {cid}: {exc}")

    # Fill the remainder with recent CRITICAL CVEs (single bulk call).
    for rec in fetch_critical(50):
        records.setdefault(rec["cve_id"], rec)

    result = list(records.values())[:50]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, indent=2))
    famous_present = [c for c in FAMOUS if c in records]
    print(f"wrote {len(result)} CVEs to {OUT}")
    print(f"recognizable CVEs included: {famous_present}")


if __name__ == "__main__":
    main()
