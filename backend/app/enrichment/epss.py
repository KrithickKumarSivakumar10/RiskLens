"""
FIRST.org EPSS (Exploit Prediction Scoring System) enrichment.
https://api.first.org/data/v1/epss?cve=CVE-1,CVE-2,...  supports BATCHING
many CVEs in one request (comma-separated), unlike NVD — so we batch
all findings' CVEs into as few calls as possible instead of one call
per finding. EPSS scores update daily, so cache TTL is short.
"""
import requests
from app.enrichment.cache import JsonCache

EPSS_URL = "https://api.first.org/data/v1/epss"
_cache = JsonCache("epss_scores", ttl_seconds=24 * 3600)


def _fetch_batch(cve_ids: list[str]) -> dict[str, float]:
    if not cve_ids:
        return {}
    try:
        resp = requests.get(EPSS_URL, params={"cve": ",".join(cve_ids)}, timeout=8)
        resp.raise_for_status()
        data = resp.json().get("data", [])
        return {row["cve"]: float(row["epss"]) for row in data}
    except (requests.RequestException, KeyError, ValueError):
        return {}


def enrich_epss(findings: list[dict], use_live_apis: bool = False) -> list[dict]:
    """
    use_live_apis mirrors enrich_nvd's gating: when False (the default,
    used for offline/demo-safe runs), stale cache entries are served
    as-is rather than triggering a live fetch — keeping the documented
    "zero network access by default" behavior actually true. When True,
    one batched live call refreshes every stale/missing CVE in a single
    request (EPSS supports batching, unlike NVD).
    """
    needed = []
    for f in findings:
        cve = f.get("cve_id", "")
        if not cve:
            continue
        cached, is_stale = _cache.get(cve)
        if cached is None or (is_stale and use_live_apis):
            needed.append(cve)

    fresh = _fetch_batch(sorted(set(needed))) if needed else {}
    for cve, score in fresh.items():
        _cache.set(cve, score)

    for f in findings:
        cve = f.get("cve_id", "")
        if not cve:
            f["epss_score"] = None
            continue
        if cve in fresh:
            f["epss_score"] = fresh[cve]
        else:
            cached, _ = _cache.get(cve)
            f["epss_score"] = cached

    return findings


if __name__ == "__main__":
    print(_fetch_batch(["CVE-2022-24999", "CVE-2023-30846"]))
