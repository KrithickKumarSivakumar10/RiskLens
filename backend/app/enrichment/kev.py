"""
CISA Known Exploited Vulnerabilities (KEV) enrichment.

Live source: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
This feed is small (~1-1.5MB) and updated daily — the efficient pattern
is to download the WHOLE feed once per run (not per-CVE), build a
set of listed CVE IDs, and check membership locally. That's one HTTP
call no matter how many findings you have.
"""
import requests
from app.enrichment.cache import JsonCache

KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_cache = JsonCache("kev_feed", ttl_seconds=6 * 3600)


def fetch_kev_set(use_live_apis: bool = False) -> set[str]:
    """Return the full set of CVE IDs currently in the KEV catalog."""
    cached, is_stale = _cache.get("kev_ids")
    if cached and not (is_stale and use_live_apis):
        return set(cached)

    try:
        resp = requests.get(KEV_FEED_URL, timeout=8)
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
        ids = [v["cveID"] for v in vulns]
        _cache.set("kev_ids", ids)
        return set(ids)
    except (requests.RequestException, ValueError, KeyError) as e:
        # graceful degradation: KEV is unreachable — fall back to cache
        # (even if stale) rather than crashing the whole pipeline; the
        # scoring layer flags this explicitly (see scoring/scorer.py)
        if cached is not None:
            return set(cached)
        print(f"[kev] live fetch failed and no cache available: {e}")
        return set()


def enrich_kev(findings: list[dict], use_live_apis: bool = False) -> list[dict]:
    kev_ids = fetch_kev_set(use_live_apis=use_live_apis)
    for f in findings:
        f["kev_listed"] = bool(f.get("cve_id")) and f["cve_id"].upper() in kev_ids
    return findings


if __name__ == "__main__":
    ids = fetch_kev_set()
    print(f"KEV catalog size: {len(ids)}")
