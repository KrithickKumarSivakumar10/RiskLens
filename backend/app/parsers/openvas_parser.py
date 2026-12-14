"""
Parser for OpenVAS / Greenbone Vulnerability Manager (GVM) XML output —
the raw <get_results_response> export from `gvm-cli` / the GMP API's
get_results command (also what the GSA web UI's "Export -> XML" produces).

SECURITY NOTE: same XXE risk as any other scanner XML (see nmap_parser.py)
-- raw report files are untrusted input, so we parse with defusedxml
instead of stdlib ElementTree.

OpenVAS report shape (one <result> per detection):
    <result id="...">
      <name>MariaDB / Oracle MySQL Detection (MySQL Protocol)</name>
      <host>192.168.65.254<hostname>host.docker.internal</hostname></host>
      <port>3306/tcp</port>
      <nvt oid="1.3.6.1.4.1.25623...">
        <name>...</name>
        <cvss_base>0.0</cvss_base>
        <tags>cvss_base_vector=...|summary=...|insight=...</tags>
      </nvt>
      <threat>Log</threat>          -- GVM's own severity label: Log|Low|Medium|High|Critical
      <severity>0.0</severity>       -- CVSS-like float, 0.0 for pure info/log entries
      <description>...</description>
    </result>

Most results from a default/unauthenticated scan are "Log" (service
detection, not a vulnerability) -- that's expected and correct, not a
parsing gap. We keep them (as "info" severity) rather than dropping them,
same policy as the other parsers: let the scorer decide what's noise.
"""
from defusedxml import ElementTree as ET
from datetime import datetime, timezone
from app.models import make_finding_id
from app.assets import normalize_asset

# GVM's own "threat" label -> our normalized severity vocabulary
THREAT_MAP = {
    "critical": "critical", "high": "high", "medium": "medium",
    "low": "low", "log": "info", "none": "info",
}


def parse_openvas(path: str) -> list[dict]:
    tree = ET.parse(path)   # raises on XXE/DTD attack payloads, same as nmap_parser
    root = tree.getroot()

    findings = []
    now = datetime.now(timezone.utc).isoformat()

    for result_el in root.findall(".//result"):
        title = (result_el.findtext("name") or "Unknown OpenVAS Finding").strip()

        host_el = result_el.find("host")
        # <host> has mixed content: the IP as direct text, plus a nested
        # <hostname> child -- prefer the readable hostname when present,
        # same precedent as nmap_parser preferring hostname over raw IP.
        asset = "unknown"
        if host_el is not None:
            hostname_el = host_el.find("hostname")
            if hostname_el is not None and hostname_el.text:
                asset = hostname_el.text.strip()
            elif host_el.text and host_el.text.strip():
                asset = host_el.text.strip()
        asset = normalize_asset(asset)

        port_raw = (result_el.findtext("port") or "").strip()  # e.g. "3306/tcp" or "general/tcp"
        port = port_raw.split("/")[0] if port_raw and port_raw.split("/")[0].isdigit() else ""

        threat = (result_el.findtext("threat") or "Log").strip().lower()
        severity_raw = THREAT_MAP.get(threat, "info")

        desc = (result_el.findtext("description") or "").strip()

        # OpenVAS doesn't put CVEs in a dedicated element on <result> --
        # they show up (when present) inside the NVT's free-text <tags>
        # blob as "cve=CVE-XXXX-XXXXX". No CVE tag means no CVE, not a
        # parsing failure -- most "Log" entries are pure service detection.
        cve_id = ""
        nvt_el = result_el.find("nvt")
        tags_text = (nvt_el.findtext("tags") or "") if nvt_el is not None else ""
        for segment in tags_text.split("|"):
            if segment.lower().startswith("cve="):
                candidate = segment.split("=", 1)[1].strip().upper()
                if candidate and candidate != "NOCVE":
                    cve_id = candidate.split(",")[0]
                break

        findings.append({
            "finding_id": make_finding_id("openvas", asset, port, cve_id, title),
            "source_scanner": "openvas",
            "asset": asset,
            "port": port,
            "title": title,
            "description": desc,
            "cve_id": cve_id,
            "severity_raw": severity_raw,
            "evidence": f"{port_raw} :: {desc}"[:500],
            "scan_timestamp": result_el.findtext("creation_time") or now,
            "asset_criticality": "medium",
        })

    return findings


if __name__ == "__main__":
    import sys, pprint
    results = parse_openvas(sys.argv[1] if len(sys.argv) > 1 else "../fixtures/openvas_report.xml")
    pprint.pprint(results)
    print(f"\nParsed {len(results)} OpenVAS findings")
