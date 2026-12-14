"""
Common normalized finding schema.

Every parser (ZAP / Nuclei / Nmap / OpenVAS / ...) must emit a list of
dicts that conform to this shape. This is the contract that lets
dedup / enrichment / scoring stay scanner-agnostic.
"""
from dataclasses import dataclass, field, asdict
from typing import Optional
import hashlib


NORMALIZED_FIELDS = [
    "finding_id",       # stable hash we generate (see make_finding_id)
    "source_scanner",   # "zap" | "nuclei" | "nmap" | "openvas"
    "asset",            # host / IP / URL — the thing that's vulnerable
    "port",             # optional, "" if not applicable
    "title",            # short human title of the finding
    "description",      # longer text (used for fuzzy dedup similarity)
    "cve_id",           # "CVE-2023-12345" or "" if none mapped
    "severity_raw",     # scanner's own severity label/number
    "evidence",         # raw evidence snippet / request-response / plugin output
    "scan_timestamp",   # ISO8601 string
    "asset_criticality", # filled in later from an asset inventory, default "medium"
]


def make_finding_id(source_scanner: str, asset: str, port: str, cve_id: str, title: str) -> str:
    """
    Deterministic ID for EXACT dedup: same asset + same port + same
    vulnerability (CVE if present, else normalized title) => same id,
    REGARDLESS of which scanner produced it. That's what lets exact
    dedup collapse duplicates across ZAP/Nuclei/Nmap.
    """
    key_vuln = cve_id.strip().upper() if cve_id else title.strip().lower()
    raw = f"{asset.strip().lower()}|{port}|{key_vuln}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


@dataclass
class Finding:
    finding_id: str
    source_scanner: str
    asset: str
    port: str
    title: str
    description: str
    cve_id: str
    severity_raw: str
    evidence: str
    scan_timestamp: str
    asset_criticality: str = "medium"

    # filled in by later pipeline stages, kept optional so early stages
    # don't need to know about them
    contributing_scanners: list = field(default_factory=list)
    dedup_type: str = "unique"       # "unique" | "exact_merge" | "fuzzy_merge"
    kev_listed: Optional[bool] = None
    epss_score: Optional[float] = None
    cvss_score: Optional[float] = None
    risk_score: Optional[float] = None
    risk_band: Optional[str] = None  # "Critical" | "High" | "Medium" | "Low"
    score_breakdown: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)
