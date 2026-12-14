"""
NVD CVE API 2.0 enrichment — fetches the authoritative CVSS base score
for each CVE. https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-XXXX-XXXXX

NVD rate-limits unauthenticated callers hard (5 req/30s). Get a free
API key (https://nvd.nist.gov/developers/request-an-api-key) and send
it as the `apiKey` header to raise that to 50 req/30s — request one
before the hackathon, don't leave it to demo day. Per-CVE results are
cached indefinitely (a CVE's base CVSS score essentially never
changes) so a re-run of the same fixture set costs zero live calls.
"""
import os
import time
import requests
from app.enrichment.cache import JsonCache

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
_cache = JsonCache("nvd_cvss", ttl_seconds=30 * 24 * 3600)  # CVSS scores are effectively static


def _fetch_one(cve_id: str) -> float | None:
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    try:
        resp = requests.get(NVD_URL, params={"cveId": cve_id}, headers=headers, timeout=8)
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
        if not vulns:
            return None
        metrics = vulns[0]["cve"].get("metrics", {})
        # prefer CVSS v3.1, fall back to v3.0, then v2
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                return float(metrics[key][0]["cvssData"]["baseScore"])
        return None
    except (requests.RequestException, KeyError, ValueError, IndexError):
        return None


def enrich_nvd(findings: list[dict], max_live_calls: int = 2) -> list[dict]:
    """
    max_live_calls caps how many findings actually hit the live NVD API
    in one run (demo-safety per the strategy doc: "1-2 live calls,
    serve the rest from cache"). Everything else is served from cache;
    if a CVE isn't cached and we're out of live-call budget, we
    degrade to CVSS=None and the scorer flags it as CVSS-unknown.
    """
    live_calls_used = 0
    for f in findings:
        cve = f.get("cve_id", "")
        if not cve:
            f["cvss_score"] = None
            continue

        cached, is_stale = _cache.get(cve)
        if cached is not None and not is_stale:
            f["cvss_score"] = cached
            continue

        if live_calls_used >= max_live_calls:
            f["cvss_score"] = cached  # possibly None — degrade gracefully
            continue

        score = _fetch_one(cve)
        live_calls_used += 1
        time.sleep(0.3)  # be polite to the rate limit
        if score is not None:
            _cache.set(cve, score)
        f["cvss_score"] = score if score is not None else cached

    return findings


if __name__ == "__main__":
    print(_fetch_one("CVE-2022-24999"))
