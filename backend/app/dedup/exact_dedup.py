"""
Exact dedup: findings from different scanners that share the same
finding_id (same asset + port + CVE-or-title, see models.make_finding_id)
are the same underlying vulnerability seen twice. Merge them into one
record and keep a list of which scanners confirmed it — multi-scanner
confirmation is itself a useful signal (see scoring/scorer.py).
"""
from collections import defaultdict


def exact_dedup(findings: list[dict]) -> list[dict]:
    groups = defaultdict(list)
    for f in findings:
        groups[f["finding_id"]].append(f)

    merged = []
    for finding_id, group in groups.items():
        if len(group) == 1:
            rec = dict(group[0])
            scanners = rec.get("contributing_scanners") or ([rec["source_scanner"]] if rec.get("source_scanner") else [])
            rec["contributing_scanners"] = sorted({s for s in scanners if s})
            rec["dedup_type"] = rec.get("dedup_type") or "unique"
            merged.append(rec)
            continue

        # merge: keep the record with the richest description/evidence as the
        # base, union the scanner list, prefer a non-empty CVE if any member has one
        base = max(group, key=lambda r: len(r.get("description", "") or ""))
        rec = dict(base)
        rec["contributing_scanners"] = sorted({
            s for g in group
            for s in (g.get("contributing_scanners") or ([g.get("source_scanner")] if g.get("source_scanner") else []))
            if s
        })
        rec["dedup_type"] = "exact_merge"
        if not rec.get("cve_id"):
            for g in group:
                if g.get("cve_id"):
                    rec["cve_id"] = g["cve_id"]
                    break
        merged.append(rec)

    return merged


if __name__ == "__main__":
    import sys, pathlib
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
    from parsers.zap_parser import parse_zap
    from parsers.nuclei_parser import parse_nuclei
    all_f = parse_zap("../../fixtures/zap_report.json") + parse_nuclei("../../fixtures/nuclei_report.jsonl")
    out = exact_dedup(all_f)
    print(f"in={len(all_f)} out={len(out)}")
