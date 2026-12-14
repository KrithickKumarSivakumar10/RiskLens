"""
Parser for Nmap XML output (`nmap -sV --script vuln -oX out.xml`).

SECURITY NOTE (this is the answer to the "XXE risk" interview question
for Member 1 / Member 7): raw scanner XML is untrusted input. Python's
stdlib xml.etree.ElementTree resolves external entities by default,
which makes it vulnerable to XXE (file disclosure / SSRF via a
malicious <!DOCTYPE> + <!ENTITY> in a crafted "scanner report"). We
parse with defusedxml.ElementTree instead, which disables external
entity resolution, DTD-based billion-laughs expansion, and external
DTD fetches — it raises instead of silently resolving them.
"""
import re
from defusedxml import ElementTree as ET
from datetime import datetime, timezone
from app.models import make_finding_id
from app.assets import normalize_asset

# vulners NSE script output is tab-separated per match:
#   [*EXPLOIT*\t]<ADVISORY-ID>\t<CVSS-FLOAT>\t<URL>
# e.g. "NODEJS:602\t0.0\thttps://vulners.com/nodejs/NODEJS:602" -- the
# score is real and meaningful (vulners' own confidence for that CPE
# match), so we read it instead of defaulting every no-CVE vulners hit
# to a blanket "medium" regardless of whether the match was a 0.0
# throwaway or a genuine 9+ advisory.
_VULNERS_SCORE_RE = re.compile(r"^\S+\t(\d+(?:\.\d+)?)\t\S+$", re.MULTILINE)


def _severity_from_cvss(score: float) -> str:
    """FIRST.org CVSS v3.1 severity tiers -- same boundaries scorer.py uses."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def parse_nmap(path: str) -> list[dict]:
    tree = ET.parse(path)   # raises defusedxml.EntitiesForbidden / DTDForbidden on attack payloads
    root = tree.getroot()

    findings = []
    now = datetime.now(timezone.utc).isoformat()

    for host_el in root.findall("host"):
        addr_el = host_el.find("address")
        host = addr_el.get("addr") if addr_el is not None else "unknown"
        hostname_el = host_el.find("hostnames/hostname")
        if hostname_el is not None and hostname_el.get("name"):
            host = hostname_el.get("name")  # prefer the readable hostname when present
        host = normalize_asset(host)

        for port_el in host_el.findall("ports/port"):
            port = port_el.get("portid", "")
            service_el = port_el.find("service")
            service_name = service_el.get("name", "") if service_el is not None else ""
            product = service_el.get("product", "") if service_el is not None else ""

            # Nmap NSE vuln/vulners scripts are where the actual findings live
            for script_el in port_el.findall("script"):
                script_id = script_el.get("id", "")
                output = script_el.get("output", "")
                if not output:
                    continue

                # only treat vuln-oriented scripts as findings, not banner-grab scripts
                if script_id not in ("vulners", "vuln", "redis-info", "http-vuln-cve2021-41773",
                                      "ssl-heartbleed", "smb-vuln-ms17-010"):
                    continue

                # An NSE script that FAILED to run (couldn't negotiate a
                # connection, timed out, etc.) is not a vulnerability --
                # it's tooling noise. Nmap prefixes that output with
                # "ERROR:" and it must never be scored/displayed as if the
                # script had actually confirmed something (seen in
                # practice: ssl-heartbleed against a non-TLS port reports
                # "ERROR: Script execution failed" and would otherwise be
                # ingested as a real Medium-severity finding).
                if output.strip().upper().startswith("ERROR:"):
                    continue

                cve_id = ""
                for token in output.replace("\t", " ").split():
                    if token.upper().startswith("CVE-"):
                        cve_id = token.upper().strip(",;")
                        break

                title = f"{script_id} finding on {service_name or product} ({port}/tcp)"

                if cve_id:
                    # a real CVE was named -- let enrichment fetch the
                    # authoritative NVD CVSS; "high" here is just a
                    # placeholder until that lookup replaces it.
                    severity_raw = "high"
                elif script_id == "vulners":
                    # no CVE, but vulners reports its own per-match score
                    # inline -- use the HIGHEST score across all matched
                    # advisories for this port rather than guessing.
                    scores = [float(m) for m in _VULNERS_SCORE_RE.findall(output)]
                    severity_raw = _severity_from_cvss(max(scores)) if scores else "low"
                else:
                    # non-vulners, no-CVE vuln script (redis-info etc.) --
                    # nothing structured to read a real score from.
                    severity_raw = "medium"

                findings.append({
                    "finding_id": make_finding_id("nmap", host, port, cve_id, title),
                    "source_scanner": "nmap",
                    "asset": host,
                    "port": port,
                    "title": title,
                    "description": output.replace("\t", " "),
                    "cve_id": cve_id,
                    "severity_raw": severity_raw,  # refined further later during CVE-based enrichment
                    "evidence": f"{service_name} {product} :: {output[:200]}",
                    "scan_timestamp": now,
                    "asset_criticality": "medium",
                })

    return findings


if __name__ == "__main__":
    import sys, pprint
    results = parse_nmap(sys.argv[1] if len(sys.argv) > 1 else "../fixtures/nmap_report.xml")
    pprint.pprint(results)
    print(f"\nParsed {len(results)} Nmap findings")
