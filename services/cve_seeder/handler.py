"""CVE seeder Lambda (run-on-demand batch job).

Fetches CVEs from the NVD API in batches and writes them to the DynamoDB CVE
table. Run only when you need to (re)seed; it is NOT invoked automatically on
deploy. Invoke it with scripts/seed_cve_table.sh (or the console/CLI).

This Lambda runs OUTSIDE the VPC so it has internet egress to NVD. The ECS
worker reads the table from inside the isolated VPC via the DynamoDB gateway
endpoint. If NVD is unreachable, the Lambda falls back to the bundled snapshot
(cve_seed.json) so seeding still succeeds.

Event (all optional):
  {"target_count": 50, "batch_size": 25, "use_fallback": false}
"""
import json
import os
import urllib.parse
import urllib.request
from pathlib import Path

import boto3

TABLE_NAME = os.environ.get("CVE_TABLE_NAME", "")
NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
HEADERS = {"User-Agent": "agentcore-observability-demo-seed/1.0"}
FALLBACK = Path(__file__).parent / "cve_seed.json"

dynamodb = boto3.resource("dynamodb")


def _pick_cvss(metrics: dict):
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            data = metrics[key][0]["cvssData"]
            severity = metrics[key][0].get("baseSeverity") or data.get("baseSeverity") or ""
            return data.get("baseScore"), severity, data.get("vectorString", "")
    return None, "", ""


def _to_record(cve: dict) -> dict:
    descs = cve.get("descriptions", [])
    english = next((d["value"] for d in descs if d.get("lang") == "en"), "")
    score, severity, vector = _pick_cvss(cve.get("metrics", {}))
    return {
        "cve_id": cve["id"],
        "published": cve.get("published", ""),
        "cvss_score": str(score) if score is not None else "",
        "cvss_severity": severity,
        "cvss_vector": vector,
        "description": english[:1000],
    }


def _fetch_batch(start_index: int, batch_size: int) -> list:
    params = urllib.parse.urlencode(
        {
            "cvssV3Severity": "CRITICAL",
            "resultsPerPage": batch_size,
            "startIndex": start_index,
        }
    )
    req = urllib.request.Request(f"{NVD_BASE}?{params}", headers=HEADERS)
    with urllib.request.urlopen(req, timeout=30) as r:
        data = json.load(r)
    return [_to_record(v["cve"]) for v in data.get("vulnerabilities", [])]


def _load_fallback() -> list:
    records = json.loads(FALLBACK.read_text())
    for rec in records:
        if rec.get("cvss_score") is not None:
            rec["cvss_score"] = str(rec["cvss_score"])
    return records


def _write(records: list) -> int:
    table = dynamodb.Table(TABLE_NAME)
    with table.batch_writer(overwrite_by_pkeys=["cve_id"]) as batch:
        for rec in records:
            batch.put_item(Item=rec)
    return len(records)


def handler(event, context):
    event = event or {}
    target = int(event.get("target_count", 50))
    batch_size = int(event.get("batch_size", 25))

    records = {}
    source = "nvd"

    if not event.get("use_fallback"):
        try:
            start = 0
            while len(records) < target:
                batch = _fetch_batch(start, min(batch_size, target - len(records)))
                if not batch:
                    break
                for rec in batch:
                    records[rec["cve_id"]] = rec
                start += batch_size
        except Exception as exc:  # noqa: BLE001 - fall back to bundled snapshot
            print(f"NVD fetch failed ({exc}); using bundled fallback")
            records = {}
            source = "fallback"

    if not records:
        source = "fallback"
        for rec in _load_fallback():
            records[rec["cve_id"]] = rec

    items = list(records.values())[:target]
    written = _write(items)
    result = {"written": written, "source": source, "table": TABLE_NAME}
    print(json.dumps(result))
    return result


if __name__ == "__main__":  # pragma: no cover - local smoke test
    print(handler({"use_fallback": True}, None))
