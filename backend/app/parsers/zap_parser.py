"""
Parser for OWASP ZAP JSON reports (zap-report.json produced by
`zap-full-scan.py -J zap_report.json` or the "Export as JSON" option).

Input: path to a ZAP JSON report.
Output: list[dict] conforming to models.NORMALIZED_FIELDS.
"""
import json
from datetime import datetime, timezone
from app.models import make_finding_id
from app.assets import normalize_asset

# ZAP risk codes: 0=Info, 1=Low, 2=Medium, 3=High
RISK_MAP = {"0": "info", "1": "low", "2": "medium", "3": "high"}


def parse_zap(path: str) -> list[dict]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    findings = []
    now = datetime.now(timezone.utc).isoformat()

    for site in data.get("site", []):
        host = normalize_asset(site.get("@host", site.get("@name", "unknown")))
        port = site.get("@port", "")

        for alert in site.get("alerts", []):
            title = alert.get("name", "Unknown ZAP Alert")
            cve_id = (alert.get("cveid") or "").strip()
            severity_raw = RISK_MAP.get(str(alert.get("riskcode", "1")), "low")
            desc = alert.get("desc", "")

            instances = alert.get("instances", [])
            evidence = "; ".join(
                f"{i.get('uri','')} :: {i.get('evidence','')}" for i in instances
            ) if instances else ""

            findings.append({
                "finding_id": make_finding_id("zap", host, str(port), cve_id, title),
                "source_scanner": "zap",
                "asset": host,
                "port": str(port),
                "title": title,
                "description": desc,
                "cve_id": cve_id,
                "severity_raw": severity_raw,
                "evidence": evidence,
                "scan_timestamp": data.get("@generated", now),
                "asset_criticality": "medium",
            })

    return findings


if __name__ == "__main__":
    import sys, pprint
    results = parse_zap(sys.argv[1] if len(sys.argv) > 1 else "../fixtures/zap_report.json")
    pprint.pprint(results)
    print(f"\nParsed {len(results)} ZAP findings")
