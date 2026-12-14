"""
Guards the core invariant of the impact/likelihood risk matrix:
likelihood can only ESCALATE a finding's band upward from its impact
tier, never demote it below. This is what makes "a Critical-CVSS
finding shows up as Medium/Low" structurally impossible rather than
something that has to be re-checked by hand after every edit to the
matrix or the tier thresholds.

Run: pytest backend/tests/test_scorer_matrix.py -v
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from app.scoring.scorer import (
    BAND_ORDER,
    ESCALATION_MATRIX,
    _impact_tier,
    _likelihood_tier,
    score_finding,
)


def test_matrix_never_demotes_below_impact_floor():
    for impact_tier, row in ESCALATION_MATRIX.items():
        for likelihood_tier, band in row.items():
            assert BAND_ORDER[band] >= BAND_ORDER[impact_tier], (
                f"impact={impact_tier} likelihood={likelihood_tier} "
                f"resolved to band={band}, which is BELOW the impact "
                f"tier itself -- this is the exact bug the matrix "
                f"redesign exists to prevent."
            )


def test_sql_injection_like_finding_is_critical_regardless_of_epss():
    for epss in (0.0, 0.001, 0.02224, 0.5, 0.99):
        finding = {
            "cvss_score": 9.8,
            "epss_score": epss,
            "kev_listed": False,
            "asset_criticality": "medium",
            "source_scanner": "nuclei",
            "contributing_scanners": ["nuclei", "zap"],
        }
        scored = score_finding(dict(finding))
        assert scored["risk_band"] == "Critical", (
            f"CVSS 9.8 finding with EPSS={epss} scored "
            f"{scored['risk_band']}, expected Critical"
        )


def test_kev_confirmed_escalates_one_tier():
    # Medium impact (CVSS 5.0), NOT KEV-listed -> Medium band
    base = {"cvss_score": 5.0, "epss_score": 0.05, "kev_listed": False,
            "asset_criticality": "medium", "source_scanner": "nuclei"}
    assert score_finding(dict(base))["risk_band"] == "Medium"

    # Same finding, KEV-listed -> escalates to High
    kev = dict(base, kev_listed=True)
    assert score_finding(kev)["risk_band"] == "High"


def test_numeric_score_never_disagrees_with_band():
    """The displayed number must always fall inside its own band's
    range, so a dashboard never shows something confusing like
    'Critical - 40.0'."""
    from app.scoring.scorer import BAND_NUMERIC_RANGE

    cases = [
        {"cvss_score": 9.8, "epss_score": 0.02, "kev_listed": False, "asset_criticality": "low"},
        {"cvss_score": 3.1, "epss_score": 0.9, "kev_listed": True, "asset_criticality": "critical"},
        {"cvss_score": 6.5, "epss_score": None, "kev_listed": False, "asset_criticality": "medium"},
    ]
    for c in cases:
        c.setdefault("source_scanner", "nuclei")
        scored = score_finding(dict(c))
        lo, hi = BAND_NUMERIC_RANGE[scored["risk_band"]]
        assert lo <= scored["risk_score"] <= hi


def test_impact_tier_thresholds():
    assert _impact_tier(9.8) == "Critical"
    assert _impact_tier(9.0) == "Critical"
    assert _impact_tier(8.9) == "High"
    assert _impact_tier(7.0) == "High"
    assert _impact_tier(6.9) == "Medium"
    assert _impact_tier(4.0) == "Medium"
    assert _impact_tier(3.9) == "Low"
    assert _impact_tier(0.0) == "Low"


def test_likelihood_tier_kev_overrides_epss():
    assert _likelihood_tier(0.01, kev_listed=True) == "confirmed"
    assert _likelihood_tier(None, kev_listed=True) == "confirmed"


if __name__ == "__main__":
    import subprocess
    subprocess.run(["pytest", __file__, "-v"])
