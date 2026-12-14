"""
Composite risk scorer — the piece every other module's output converges
into (Member 4's deliverable, and the architecture's integration point).

--------------------------------------------------------------------------
v2 design: IMPACT x LIKELIHOOD RISK MATRIX (not a weighted average)
--------------------------------------------------------------------------
v1 of this scorer blended EPSS and CVSS into one weighted-average number
(0.30*EPSS + 0.35*CVSS + bonuses). That shape has a structural bug: a
severe-impact finding (CVSS 9.8 SQL injection) with low *current*
exploitation prevalence (EPSS 2%) gets its severity diluted by the
average and can land in "Medium" -- which is exactly backwards for
security triage. Impact and likelihood are two different questions
("how bad IF it happens" vs "how likely IS it right now") and averaging
them lets a low answer to one hide a high answer to the other. EPSS in
particular is a snapshot that can jump overnight once an exploit gets
weaponized -- a scorer that only reacts *after* that jump is reacting a
day too late for a finding that was always going to be catastrophic.

Fix: score IMPACT and LIKELIHOOD as separate tiers, then look up the
risk BAND from a matrix (industry-standard shape, e.g. NIST SP 800-30 /
FAIR risk matrices) instead of a linear formula. This makes the "a
Critical-impact finding can never be hidden below High" property a
structural guarantee of the matrix, not a bolted-on floor that has to be
independently re-verified for every future weight tweak.

IMPACT tier <- CVSS (or scanner-severity fallback if no CVSS mapped):
    Critical (CVSS 9.0-10.0) / High (7.0-8.9) / Medium (4.0-6.9) / Low (<4.0)
    This is FIRST.org's own qualitative CVSS v3 mapping, not invented here.

LIKELIHOOD tier <- KEV + EPSS:
    Confirmed  : KEV-listed (actively exploited in the wild, no probability
                 estimate needed -- this is not a "maybe")
    High       : EPSS >= 0.50   (>=50% chance of exploitation attempt)
    Medium     : EPSS >= 0.10
    Low        : EPSS >= 0.01
    Very Low   : EPSS <  0.01

band = ESCALATION_MATRIX[impact][likelihood], and impact tier is always
the FLOOR of that band -- likelihood can only ESCALATE a finding to a
higher band (e.g. KEV-confirmed exploitation on a Medium-impact finding
pushes it to High), never demote it below its impact tier. A CVSS 9.8
SQL injection is Critical band whether EPSS is 2% or 90%, full stop --
severity is a property of the vulnerability itself and must never be
diluted by a *current* exploitation-prevalence snapshot that can (and
does) change overnight once a public PoC drops. This is the same
principle CVSS Temporal/Threat metrics and the KEV catalog use in
practice: exploitation evidence escalates urgency on top of severity,
it does not get averaged against it.

The band from the matrix is the ONE source of truth for risk_band.
A secondary 0-100 numeric score is still computed (for fine-grained
ordering *within* a band -- e.g. two Critical findings, which do we
ticket first), and is clamped to that band's numeric range so the
label and the number displayed next to it never disagree (no more
"Critical - 40.0" confusion).

Multi-scanner confirmation and asset criticality still nudge the
in-band numeric score, but -- by design -- can never move a finding
across a band boundary. Corroboration and asset context matter for
sequencing tickets within a severity tier; they must not be able to
mask or inflate the underlying impact/likelihood risk classification.

Graceful degradation: if CVSS or EPSS is unavailable (feed was down,
see enrichment/*.py), we don't silently treat it as 0 (under-scores)
or crash -- we fall back to a documented conservative default and set
`degraded=True` in the breakdown so an analyst knows the tier was
estimated, not measured.
"""

BAND_ORDER = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
BAND_NUMERIC_RANGE = {
    "Low": (0, 34.9),
    "Medium": (35, 59.9),
    "High": (60, 79.9),
    "Critical": (80, 100),
}

SEVERITY_FALLBACK_CVSS = {
    # used ONLY when NVD has no CVSS for a CVE-less finding (e.g. a raw
    # ZAP/Nuclei finding with no CVE mapping) — approximate CVSS-equivalent
    # from the scanner's own severity label, clearly flagged as a fallback
    "critical": 9.0, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.5,
}

CRITICALITY_NUDGE = {
    # small, in-band-only nudges to the numeric score -- see module
    # docstring on why these can't cross a band boundary
    "critical": 6,
    "high": 3,
    "medium": 0,
    "low": -3,
}
MULTI_SCANNER_NUDGE = 4

# ESCALATION_MATRIX[impact_tier][likelihood_tier] -> risk_band
#
# Invariant (checked by tests/test_scorer_matrix.py): for every impact
# tier, band(likelihood) >= impact tier itself, for ALL likelihood
# values -- i.e. every row's minimum entry equals the row's own impact
# tier. Likelihood only ever escalates a band upward from that floor;
# it can never pull a finding below its own impact tier. That
# invariant is what makes "can a Critical CVSS ever show as
# Medium/Low" structurally impossible, rather than something that has
# to be re-verified by hand every time these tiers are edited.
ESCALATION_MATRIX = {
    "Critical": {
        "confirmed": "Critical", "high": "Critical", "medium": "Critical",
        "low": "Critical", "very_low": "Critical",
        # floor == Critical for every likelihood value: a CVSS 9.0-10.0
        # finding (unauth RCE, SQLi, ...) is always Critical band. EPSS
        # can jump overnight once a public PoC drops -- reacting to that
        # jump instead of the severity itself is a day late.
    },
    "High": {
        "confirmed": "Critical", "high": "High", "medium": "High",
        "low": "High", "very_low": "High",
        # floor == High; KEV-confirmed exploitation escalates one tier
        # to Critical (urgent regardless of "only" High severity).
    },
    "Medium": {
        "confirmed": "High", "high": "Medium", "medium": "Medium",
        "low": "Medium", "very_low": "Medium",
        # floor == Medium; KEV escalates to High.
    },
    "Low": {
        "confirmed": "Medium", "high": "Low", "medium": "Low",
        "low": "Low", "very_low": "Low",
        # floor == Low; KEV escalates to Medium.
    },
}


def _impact_tier(cvss: float) -> str:
    if cvss >= 9.0:
        return "Critical"
    if cvss >= 7.0:
        return "High"
    if cvss >= 4.0:
        return "Medium"
    return "Low"


def _likelihood_tier(epss, kev_listed: bool) -> str:
    if kev_listed:
        return "confirmed"
    if epss is None:
        return "medium"  # unknown-exploitation defaults to a middling
        # tier, not "very_low" -- absence of an EPSS score is NOT evidence
        # of low exploitability, it usually just means no CVE was mapped
    if epss >= 0.50:
        return "high"
    if epss >= 0.10:
        return "medium"
    if epss >= 0.01:
        return "low"
    return "very_low"


def score_finding(f: dict) -> dict:
    breakdown = {}
    degraded = False

    cvss = f.get("cvss_score")
    if cvss is None:
        cvss = SEVERITY_FALLBACK_CVSS.get(f.get("severity_raw", "medium"), 5.0)
        breakdown["cvss_source"] = "fallback_from_severity_label"
        degraded = True
    else:
        breakdown["cvss_source"] = "nvd"

    epss = f.get("epss_score")
    if epss is None:
        breakdown["epss_source"] = "unavailable_treated_as_medium_likelihood"
        degraded = True
    else:
        breakdown["epss_source"] = "epss_api"

    kev_listed = bool(f.get("kev_listed"))

    impact = _impact_tier(cvss)
    likelihood = _likelihood_tier(epss, kev_listed)
    band = ESCALATION_MATRIX[impact][likelihood]

    breakdown["impact_tier"] = impact
    breakdown["impact_cvss"] = cvss
    breakdown["likelihood_tier"] = likelihood
    breakdown["likelihood_epss"] = epss
    breakdown["kev_listed"] = kev_listed
    breakdown["matrix_lookup"] = f"{impact} impact x {likelihood} likelihood -> {band}"

    # ---- numeric score: position WITHIN the band, for ordering only ----
    lo, hi = BAND_NUMERIC_RANGE[band]
    # base position inside the band driven by how far into the tier the
    # raw cvss/epss values sit (purely for tie-breaking/ordering, never
    # for reclassifying the band itself)
    cvss_frac = min(cvss / 10.0, 1.0)
    epss_frac = min((epss if epss is not None else 0.1), 1.0)
    position = (cvss_frac * 0.5 + epss_frac * 0.5)  # 0..1
    score = lo + position * (hi - lo)

    scanners = f.get("contributing_scanners") or [f.get("source_scanner")]
    multi_scanner = len(set(scanners)) >= 2
    if multi_scanner:
        score += MULTI_SCANNER_NUDGE
    breakdown["multi_scanner_bonus"] = MULTI_SCANNER_NUDGE if multi_scanner else 0
    breakdown["confirmed_by"] = sorted(set(scanners))

    criticality = f.get("asset_criticality", "medium")
    nudge = CRITICALITY_NUDGE.get(criticality, 0)
    score += nudge
    breakdown["asset_criticality"] = criticality
    breakdown["criticality_nudge"] = nudge

    # clamp back into the band's numeric range -- nudges/bonuses can move
    # a finding within its band but must NEVER cross a boundary, or we'd
    # reintroduce the exact "corroboration/asset-context masks true risk"
    # bug this redesign exists to close
    score = max(lo, min(score, hi))
    score = round(score, 1)

    breakdown["degraded"] = degraded

    f["risk_score"] = score
    f["risk_band"] = band
    f["score_breakdown"] = breakdown
    return f


def score_all(findings: list[dict]) -> list[dict]:
    return [score_finding(f) for f in findings]


def rank(findings: list[dict]) -> list[dict]:
    # ordering is safe to do purely on risk_score because the score is
    # clamped inside its band's numeric range -- a Critical finding's
    # score (80-100) always outranks a High finding's (60-79.9), etc.
    return sorted(findings, key=lambda f: f["risk_score"], reverse=True)
