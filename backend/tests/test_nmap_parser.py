"""
Regression tests for Nmap NSE-script edge cases that were silently
mis-scored in practice before being caught and fixed:

1. A script that FAILS TO RUN ("ERROR: Script execution failed") was
   being ingested as if it had confirmed a real vulnerability
   (observed: ssl-heartbleed against a non-TLS port -> fake Medium
   "Heartbleed" finding on a port that was never actually tested).

2. A `vulners` match with NO CVE was blanket-defaulted to "medium"
   severity regardless of the actual confidence score vulners itself
   reports inline -- a genuine 0.0-relevance match and a genuine 9+
   advisory were being scored identically.

fixtures/nmap_report_edge_cases.xml reproduces both, plus a CVE-bearing
vulners match as a control (must still surface normally).
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from app.parsers.nmap_parser import parse_nmap

FIXTURE = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "nmap_report_edge_cases.xml"


def test_failed_script_execution_produces_no_finding():
    findings = parse_nmap(str(FIXTURE))
    assert not any("5432" == f["port"] for f in findings), (
        "a script that errored out (never actually tested the port) "
        "must not be ingested as a confirmed vulnerability"
    )


def test_low_confidence_vulners_match_scores_low_not_medium():
    findings = parse_nmap(str(FIXTURE))
    mysql = [f for f in findings if f["port"] == "3306"]
    assert len(mysql) == 1
    assert mysql[0]["severity_raw"] == "low", (
        "vulners reported this match at CVSS 0.0 -- it must not be "
        "blanket-defaulted to 'medium' just because no CVE was attached"
    )


def test_high_confidence_vulners_match_still_scores_high():
    findings = parse_nmap(str(FIXTURE))
    ssl = [f for f in findings if f["port"] == "443"]
    assert len(ssl) == 1
    # this one DOES carry a CVE (CVE-2014-0160 / Heartbleed) so it takes
    # the CVE path, not the vulners-inline-score path
    assert ssl[0]["cve_id"] == "CVE-2014-0160"
    assert ssl[0]["severity_raw"] == "high"


def test_only_two_real_findings_survive_from_three_ports():
    # 3306 (real, low) + 443 (real, high) = 2. 5432's script error must
    # not sneak through as a third.
    findings = parse_nmap(str(FIXTURE))
    assert len(findings) == 2
