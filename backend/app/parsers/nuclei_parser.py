"""
Parser for Nuclei JSONL output (`nuclei -json-export out.jsonl` or
`nuclei -jsonl -o out.jsonl`). Nuclei emits ONE JSON object per line —
NOT a single JSON array — so we parse line-by-line and skip anything
malformed instead of failing the whole batch.
"""
import json
from datetime import datetime, timezone
from app.models import make_finding_id
from app.assets import normalize_asset

SEVERITY_NORMALIZE = {
    "critical": "critical", "high": "high", "medium": "medium",
    "low": "low", "info": "info", "unknown": "low",
}


def parse_nuclei(path: str) -> list[dict]:
    findings = []
    now = datetime.now(timezone.utc).isoformat()

    with open(path, "r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                # malformed/noisy line from a partial scan — skip, don't crash the pipeline
                continue

            info = rec.get("info", {})
            host = normalize_asset(rec.get("host", "unknown"))
            port = str(rec.get("port", ""))
            title = info.get("name", rec.get("template-id", "Unknown Nuclei Finding"))
            cve_ids = info.get("classification", {}).get("cve-id") or []
            cve_id = cve_ids[0] if cve_ids else ""
            severity_raw = SEVERITY_NORMALIZE.get(info.get("severity", "low"), "low")
            desc = info.get("description", "")
            evidence = f"{rec.get('matched-at', '')} :: {rec.get('extracted-results', [])}"

            findings.append({
                "finding_id": make_finding_id("nuclei", host, port, cve_id, title),
                "source_scanner": "nuclei",
                "asset": host,
                "port": port,
                "title": title,
                "description": desc,
                "cve_id": cve_id,
                "severity_raw": severity_raw,
                "evidence": evidence,
                "scan_timestamp": rec.get("timestamp", now),
                "asset_criticality": "medium",
            })

    return findings


if __name__ == "__main__":
    import sys, pprint
    results = parse_nuclei(sys.argv[1] if len(sys.argv) > 1 else "../fixtures/nuclei_report.jsonl")
    pprint.pprint(results)
    print(f"\nParsed {len(results)} Nuclei findings")
