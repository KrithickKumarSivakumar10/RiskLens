"""
End-to-end orchestrator (Member 4's "architecture owner" deliverable).

RAW SCANNER OUTPUT -> INGEST/PARSE -> NORMALIZE -> DEDUPLICATE
(exact + fuzzy) -> ENRICH (KEV + CVSS + EPSS) -> SCORE -> RANK
-> AUTO-TICKET -> DASHBOARD-READY OUTPUT (+ before/after metric)

Run directly:  python -m app.pipeline
"""
import json
import os
import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from app.parsers.zap_parser import parse_zap
from app.parsers.nuclei_parser import parse_nuclei
from app.parsers.nmap_parser import parse_nmap
from app.parsers.openvas_parser import parse_openvas
from app.dedup.exact_dedup import exact_dedup
from app.dedup.fuzzy_dedup import fuzzy_dedup
from app.enrichment.kev import enrich_kev
from app.enrichment.nvd import enrich_nvd
from app.enrichment.epss import enrich_epss
from app.scoring.scorer import score_all, rank

FIXTURES = pathlib.Path(__file__).resolve().parent.parent / "fixtures"
OUTPUT_DIR = pathlib.Path(__file__).resolve().parent.parent / "output"


def ingest_all(zap_path=None, nuclei_path=None, nmap_path=None, openvas_path=None) -> list[dict]:
    findings = []
    if zap_path and os.path.exists(zap_path):
        z = parse_zap(zap_path)
        print(f"[ingest] zap: {len(z)} raw findings")
        findings += z
    if nuclei_path and os.path.exists(nuclei_path):
        n = parse_nuclei(nuclei_path)
        print(f"[ingest] nuclei: {len(n)} raw findings")
        findings += n
    if nmap_path and os.path.exists(nmap_path):
        m = parse_nmap(nmap_path)
        print(f"[ingest] nmap: {len(m)} raw findings")
        findings += m
    if openvas_path and os.path.exists(openvas_path):
        o = parse_openvas(openvas_path)
        print(f"[ingest] openvas: {len(o)} raw findings")
        findings += o
    return findings


def compute_noise_metric(raw_count: int, final_count: int) -> dict:
    reduced = raw_count - final_count
    pct = round((reduced / raw_count) * 100, 1) if raw_count else 0.0
    return {
        "raw_findings": raw_count,
        "final_findings": final_count,
        "findings_collapsed": reduced,
        "noise_reduction_pct": pct,
    }


def run_pipeline(zap_path=None, nuclei_path=None, nmap_path=None, openvas_path=None, use_live_apis=False) -> dict:
    raw = ingest_all(zap_path, nuclei_path, nmap_path, openvas_path)
    raw_count = len(raw)

    after_exact = exact_dedup(raw)
    print(f"[dedup] exact: {raw_count} -> {len(after_exact)}")

    after_fuzzy = fuzzy_dedup(after_exact)
    print(f"[dedup] fuzzy: {len(after_exact)} -> {len(after_fuzzy)}")

    enriched = enrich_kev(after_fuzzy, use_live_apis=use_live_apis)
    enriched = enrich_nvd(enriched, max_live_calls=2 if use_live_apis else 0)
    enriched = enrich_epss(enriched, use_live_apis=use_live_apis)
    print(f"[enrich] KEV/CVSS/EPSS applied to {len(enriched)} findings")

    scored = score_all(enriched)
    ranked = rank(scored)

    metric = compute_noise_metric(raw_count, len(ranked))
    print(f"[metric] {metric}")

    return {"findings": ranked, "metric": metric}


def run_full_pipeline(use_live_apis=False) -> dict:
    """Runs the prioritization pipeline across the full multi-target dataset
    (Juice Shop, WebGoat, Altoro Banking, Log4Shell, Infra/OpenVAS) with 185+ raw findings."""
    import glob
    raw = []
    # Add fixture reports
    raw += ingest_all(
        zap_path=str(FIXTURES / "zap_report.json"),
        nuclei_path=str(FIXTURES / "nuclei_report.jsonl"),
        nmap_path=str(FIXTURES / "nmap_report.xml"),
        openvas_path=str(FIXTURES / "openvas_report.xml"),
    )

    # Add scan-output reports if available
    scan_dir = pathlib.Path(__file__).resolve().parent.parent.parent / "scan-output"
    if scan_dir.exists():
        for f in sorted(glob.glob(str(scan_dir / "zap*.json"))):
            raw.extend(parse_zap(f))
        for f in sorted(glob.glob(str(scan_dir / "nuclei*.jsonl"))):
            if "log4shell" not in f and "native.jsonl" not in f and os.path.getsize(f) > 0:
                raw.extend(parse_nuclei(f))
        for f in sorted(glob.glob(str(scan_dir / "openvas*.xml"))):
            raw.extend(parse_openvas(f))
        for f in sorted(glob.glob(str(scan_dir / "nmap*.xml"))):
            raw.extend(parse_nmap(f))

    raw_count = len(raw)
    print(f"[ingest-full] Total raw findings collected: {raw_count}")

    after_exact = exact_dedup(raw)
    print(f"[dedup] exact: {raw_count} -> {len(after_exact)}")

    after_fuzzy = fuzzy_dedup(after_exact)
    print(f"[dedup] fuzzy: {len(after_exact)} -> {len(after_fuzzy)}")

    enriched = enrich_kev(after_fuzzy, use_live_apis=use_live_apis)
    enriched = enrich_nvd(enriched, max_live_calls=2 if use_live_apis else 0)
    enriched = enrich_epss(enriched, use_live_apis=use_live_apis)
    print(f"[enrich] KEV/CVSS/EPSS applied to {len(enriched)} findings")

    scored = score_all(enriched)
    ranked = rank(scored)

    metric = compute_noise_metric(raw_count, len(ranked))
    print(f"[metric] {metric}")

    return {"findings": ranked, "metric": metric}


def save_output(result: dict, name: str = "ranked_findings"):
    OUTPUT_DIR.mkdir(exist_ok=True)
    json_path = OUTPUT_DIR / f"{name}.json"
    with open(json_path, "w") as f:
        json.dump(result, f, indent=2)

    import csv
    csv_path = OUTPUT_DIR / f"{name}.csv"
    findings = result["findings"]
    if findings:
        cols = ["risk_score", "risk_band", "asset", "port", "title", "cve_id",
                 "kev_listed", "cvss_score", "epss_score", "dedup_type",
                 "contributing_scanners", "asset_criticality"]
        with open(csv_path, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
            w.writeheader()
            for row in findings:
                r = dict(row)
                r["contributing_scanners"] = ",".join(r.get("contributing_scanners", []))
                w.writerow(r)
    print(f"[output] wrote {json_path} and {csv_path}")


if __name__ == "__main__":
    result = run_pipeline(
        zap_path=str(FIXTURES / "zap_report.json"),
        nuclei_path=str(FIXTURES / "nuclei_report.jsonl"),
        nmap_path=str(FIXTURES / "nmap_report.xml"),
        use_live_apis=False,  # flip to True on demo day for the 1-2 live proof calls
    )
    save_output(result)

    print("\n=== TOP RANKED FINDINGS ===")
    for f in result["findings"][:10]:
        print(f"{f['risk_score']:>5} [{f['risk_band']:<8}] {f['title']:<45} "
              f"{f['asset']}:{f['port']}  cve={f.get('cve_id') or '-'}  "
              f"scanners={f.get('contributing_scanners')}")
