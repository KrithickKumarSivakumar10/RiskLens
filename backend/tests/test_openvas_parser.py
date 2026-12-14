"""
Regression tests for the OpenVAS/GVM parser.

Fixture is a real `get_results_response` export from a Greenbone scan
against Juice Shop (fixtures/openvas_report.xml) -- 10 results, all
"Log" threat level (pure service detection, no CVEs), which is the
honest, expected shape of a default/unauthenticated OpenVAS pass.
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from app.parsers.openvas_parser import parse_openvas

FIXTURE = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "openvas_report.xml"


def test_parses_all_results():
    findings = parse_openvas(str(FIXTURE))
    assert len(findings) == 10


def test_every_finding_conforms_to_normalized_schema():
    from app.models import NORMALIZED_FIELDS
    findings = parse_openvas(str(FIXTURE))
    for f in findings:
        for field in NORMALIZED_FIELDS:
            assert field in f, f"missing '{field}' on {f.get('title')}"
        assert f["source_scanner"] == "openvas"


def test_log_threat_maps_to_info_severity():
    # every result in this fixture is GVM's "Log" threat level -- must
    # normalize to "info", not silently default to something scarier
    findings = parse_openvas(str(FIXTURE))
    assert all(f["severity_raw"] == "info" for f in findings)


def test_no_cve_present_means_empty_string_not_crash():
    # this fixture has zero CVE-tagged results; the parser must not
    # choke or fabricate a CVE id when none exists in the NVT tags
    findings = parse_openvas(str(FIXTURE))
    assert all(f["cve_id"] == "" for f in findings)


def test_hostname_preferred_over_raw_ip_then_normalized():
    # <host>192.168.65.254<hostname>host.docker.internal</hostname></host>
    # -- the readable hostname wins over the raw IP (matching nmap_parser's
    # precedent), and THEN normalize_asset() collapses it to "localhost"
    # since host.docker.internal is Docker's name for the host machine --
    # not a distinct asset. See app/assets.py.
    findings = parse_openvas(str(FIXTURE))
    assert all(f["asset"] == "localhost" for f in findings)


def test_mysql_detection_captures_port_and_evidence():
    findings = parse_openvas(str(FIXTURE))
    mysql = [f for f in findings if "MySQL" in f["title"]]
    assert len(mysql) == 1
    assert mysql[0]["port"] == "3306"
    assert "8.0.45" in mysql[0]["evidence"]
