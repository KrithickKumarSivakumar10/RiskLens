"""
Regression tests for the SQLite persistence + finding status lifecycle
(backend/app/db.py). The scenario these protect against: a finding gets
marked Resolved/False Positive/Risk Accepted by an analyst, the pipeline
runs again (same scanners re-scan the same target), and the finding's
status must NOT silently reset back to "Open" — that would defeat the
entire point of tracking status in the first place.
"""
import importlib
import os
import sys
import tempfile
import pytest


@pytest.fixture
def db_module(monkeypatch):
    """Fresh db module pointed at a throwaway SQLite file per test."""
    tmp_dir = tempfile.mkdtemp()
    tmp_db_path = os.path.join(tmp_dir, "test_findings.db")

    # ensure a clean import so DB_PATH picks up the monkeypatched value
    sys.modules.pop("app.db", None)
    import app.db as db  # noqa: E402

    monkeypatch.setattr(db, "DB_PATH", tmp_db_path)
    db.init_db()
    yield db


def make_finding(finding_id="f1", risk_band="Critical", risk_score=94.0, scan_timestamp="2026-08-01T00:00:00Z"):
    return {
        "finding_id": finding_id,
        "asset": "juice-shop.local",
        "port": "3000",
        "title": "OWASP Juice Shop Login SQL Injection",
        "description": "SQLi via login form",
        "risk_band": risk_band,
        "risk_score": risk_score,
        "cvss_score": 9.8,
        "epss_score": 0.022,
        "kev_listed": False,
        "cve_id": "CVE-2023-30846",
        "source_scanner": "nuclei",
        "contributing_scanners": ["nuclei", "zap"],
        "dedup_type": "exact_merge",
        "evidence": "POST /rest/user/login",
        "score_breakdown": {"impact_tier": "Critical"},
        "scan_timestamp": scan_timestamp,
    }


def test_new_finding_defaults_to_open(db_module):
    db = db_module
    db.record_findings("run-1", [make_finding()], {"raw_findings": 1, "final_findings": 1,
                                                     "findings_collapsed": 0, "noise_reduction_pct": 0})
    f = db.get_finding("f1")
    assert f["status"] == "Open"


def test_status_survives_reingest_of_same_finding(db_module):
    """The core regression: resolving a finding, then re-running the
    pipeline against the same scan data, must not reset it to Open."""
    db = db_module
    metric = {"raw_findings": 1, "final_findings": 1, "findings_collapsed": 0, "noise_reduction_pct": 0}

    db.record_findings("run-1", [make_finding()], metric)
    ok = db.update_finding_status("f1", "Resolved", reason="patched", changed_by="analyst1")
    assert ok
    assert db.get_finding("f1")["status"] == "Resolved"

    # simulate the pipeline running again against the same target —
    # same finding_id reappears in the new run's output
    db.record_findings("run-2", [make_finding()], metric)

    assert db.get_finding("f1")["status"] == "Resolved", (
        "re-ingesting a finding that already exists must preserve its status, "
        "not silently reset it back to Open"
    )


def test_first_seen_at_set_on_first_ingest(db_module):
    db = db_module
    metric = {"raw_findings": 1, "final_findings": 1, "findings_collapsed": 0, "noise_reduction_pct": 0}
    db.record_findings("run-1", [make_finding(scan_timestamp="2026-08-01T00:00:00Z")], metric)
    assert db.get_finding("f1")["first_seen_at"] == "2026-08-01T00:00:00Z"


def test_first_seen_at_survives_reingest_with_a_later_scan_timestamp(db_module):
    """The core regression: a vulnerability first found on Aug 1, then
    re-detected by a scan on Aug 20 (scan_timestamp moves forward), must
    NOT have its SLA clock reset -- first_seen_at has to stay pinned to
    Aug 1, the date the vulnerability was actually first discovered,
    even though scan_timestamp itself legitimately does move forward."""
    db = db_module
    metric = {"raw_findings": 1, "final_findings": 1, "findings_collapsed": 0, "noise_reduction_pct": 0}

    db.record_findings("run-1", [make_finding(scan_timestamp="2026-08-01T00:00:00Z")], metric)
    assert db.get_finding("f1")["first_seen_at"] == "2026-08-01T00:00:00Z"

    # same finding re-detected weeks later by a fresh scan
    db.record_findings("run-2", [make_finding(scan_timestamp="2026-08-20T00:00:00Z")], metric)

    f = db.get_finding("f1")
    assert f["first_seen_at"] == "2026-08-01T00:00:00Z", (
        "re-scanning an already-open finding must NOT reset first_seen_at -- "
        "that's the SLA clock's anchor, and resetting it hides how overdue "
        "a long-open Critical finding actually is"
    )
    assert f["scan_timestamp"] == "2026-08-20T00:00:00Z", (
        "scan_timestamp itself SHOULD move forward -- it tracks 'last "
        "confirmed present', a genuinely different fact from 'first seen'"
    )


def test_status_history_is_recorded(db_module):
    db = db_module
    metric = {"raw_findings": 1, "final_findings": 1, "findings_collapsed": 0, "noise_reduction_pct": 0}
    db.record_findings("run-1", [make_finding()], metric)

    db.update_finding_status("f1", "False Positive", reason="confirmed benign", changed_by="analyst1")
    db.update_finding_status("f1", "Open", reason="reopened after review", changed_by="analyst2")

    history = db.get_finding_status_history("f1")
    assert len(history) == 2
    # most recent first
    assert history[0]["new_status"] == "Open"
    assert history[0]["old_status"] == "False Positive"
    assert history[1]["new_status"] == "False Positive"
    assert history[1]["old_status"] == "Open"


def test_invalid_status_rejected(db_module):
    db = db_module
    metric = {"raw_findings": 1, "final_findings": 1, "findings_collapsed": 0, "noise_reduction_pct": 0}
    db.record_findings("run-1", [make_finding()], metric)
    with pytest.raises(ValueError):
        db.update_finding_status("f1", "Not A Real Status")


def test_unknown_finding_id_returns_false(db_module):
    db = db_module
    assert db.update_finding_status("does-not-exist", "Resolved") is False


def test_get_findings_filters_by_status(db_module):
    db = db_module
    metric = {"raw_findings": 2, "final_findings": 2, "findings_collapsed": 0, "noise_reduction_pct": 0}
    db.record_findings("run-1", [make_finding("f1"), make_finding("f2", risk_band="Low", risk_score=6.0)], metric)
    db.update_finding_status("f2", "Resolved")

    open_only = db.get_findings(status="Open")
    resolved_only = db.get_findings(status="Resolved")
    assert [f["finding_id"] for f in open_only] == ["f1"]
    assert [f["finding_id"] for f in resolved_only] == ["f2"]


def test_get_findings_deserializes_json_fields_like_get_finding(db_module):
    """Regression: get_findings() (list) previously returned contributing_scanners
    and score_breakdown as raw JSON strings instead of parsed list/dict,
    while get_finding() (single) parsed them — causing `.map is not a function`
    in the frontend table render. Both must return the same shapes."""
    db = db_module
    metric = {"raw_findings": 1, "final_findings": 1, "findings_collapsed": 0, "noise_reduction_pct": 0}
    db.record_findings("run-1", [make_finding()], metric)

    listed = db.get_findings()[0]
    single = db.get_finding("f1")

    assert isinstance(listed["contributing_scanners"], list)
    assert isinstance(listed["score_breakdown"], dict)
    assert isinstance(listed["kev_listed"], bool)
    assert listed["contributing_scanners"] == single["contributing_scanners"]
    assert listed["score_breakdown"] == single["score_breakdown"]


def test_clear_all_findings_wipes_everything(db_module):
    """Regression driver: findings persist across re-runs by design, so
    the database quietly accumulates every prior test run forever --
    fine day-to-day, but before a demo you want an actual clean slate.
    clear_all_findings() must remove findings, their status history,
    AND run metric snapshots, and report how many findings it removed."""
    db = db_module
    metric = {"raw_findings": 2, "final_findings": 2, "findings_collapsed": 0, "noise_reduction_pct": 0}
    db.record_findings("run-1", [make_finding("f1"), make_finding("f2")], metric)
    db.update_finding_status("f1", "Resolved", reason="fixed", changed_by="analyst1")

    removed = db.clear_all_findings()

    assert removed == 2
    assert db.get_findings() == []
    assert db.get_finding("f1") is None
    assert db.get_finding_status_history("f1") == []
    assert db.get_metrics_history() == []


def test_clear_all_findings_on_empty_db_returns_zero(db_module):
    db = db_module
    assert db.clear_all_findings() == 0


def test_new_finding_has_no_ticket_url_by_default(db_module):
    db = db_module
    metric = {"raw_findings": 1, "final_findings": 1, "findings_collapsed": 0, "noise_reduction_pct": 0}
    db.record_findings("run-1", [make_finding()], metric)
    assert db.get_finding("f1")["ticket_url"] is None


def test_mark_ticketed_sets_url_and_timestamp(db_module):
    db = db_module
    metric = {"raw_findings": 1, "final_findings": 1, "findings_collapsed": 0, "noise_reduction_pct": 0}
    db.record_findings("run-1", [make_finding()], metric)

    db.mark_ticketed("f1", "https://github.com/org/repo/issues/42")

    f = db.get_finding("f1")
    assert f["ticket_url"] == "https://github.com/org/repo/issues/42"
    assert f["ticketed_at"] is not None


def test_reconcile_merges_duplicate_finding_ids_for_same_real_finding(db_module):
    """The core regression: an asset-normalization backfill (or any future
    edit) that changes a stored row's `asset` without recomputing its
    finding_id leaves that row's primary key stale -- a fresh scan of the
    same real target then computes the correct hash, doesn't match the
    orphaned old key, and creates a duplicate. Simulated here by directly
    inserting a row with a finding_id that does NOT match its own data
    (the stale row), then ingesting a fresh finding with the CORRECT id
    for the identical (asset, port, title)."""
    db = db_module
    metric = {"raw_findings": 1, "final_findings": 1, "findings_collapsed": 0, "noise_reduction_pct": 0}

    with db.get_db() as conn:
        conn.execute("""
            INSERT INTO findings (finding_id, run_id, asset, port, title, risk_band, risk_score,
                                   scan_timestamp, ingested_at, status, status_updated_at,
                                   first_seen_at)
            VALUES ('stale-wrong-id', 'run-0', 'juice-shop.local', '3000', 'CSP Header Missing',
                    'Low', 20.0, '2026-08-01T00:00:00Z', '2026-08-01T00:00:00Z', 'Open',
                    '2026-08-01T00:00:00Z', '2026-08-01T00:00:00Z')
        """)
        conn.commit()

    correct_id = None
    import hashlib
    correct_id = hashlib.sha256("juice-shop.local|3000|csp header missing".encode()).hexdigest()[:16]

    fresh_finding = {
        "finding_id": correct_id,
        "asset": "juice-shop.local", "port": "3000", "title": "CSP Header Missing",
        "description": "", "risk_band": "Low", "risk_score": 20.0, "cve_id": "",
        "source_scanner": "zap", "scan_timestamp": "2026-08-20T00:00:00Z",
    }
    db.record_findings("run-1", [fresh_finding], metric)

    remaining = db.get_findings()
    assert len(remaining) == 1, "the stale duplicate must be merged away, not left as a second row"
    survivor = remaining[0]
    assert survivor["finding_id"] == correct_id, "the row kept must be the one whose id matches its own data"
    assert survivor["first_seen_at"] == "2026-08-01T00:00:00Z", (
        "the TRUE first-seen date from the stale row must be preserved, not overwritten by the fresh scan's date"
    )


def test_reconcile_preserves_analyst_status_from_stale_row(db_module):
    """An analyst's triage decision on the OLD (stale-keyed) row must not
    be lost when it gets merged into the correctly-keyed survivor."""
    db = db_module
    metric = {"raw_findings": 1, "final_findings": 1, "findings_collapsed": 0, "noise_reduction_pct": 0}

    with db.get_db() as conn:
        conn.execute("""
            INSERT INTO findings (finding_id, run_id, asset, port, title, risk_band, risk_score,
                                   scan_timestamp, ingested_at, status, status_updated_at, first_seen_at)
            VALUES ('stale-wrong-id-2', 'run-0', 'juice-shop.local', '443', 'Old Bug',
                    'Medium', 40.0, '2026-08-01T00:00:00Z', '2026-08-01T00:00:00Z',
                    'Risk Accepted', '2026-08-05T00:00:00Z', '2026-08-01T00:00:00Z')
        """)
        conn.commit()

    import hashlib
    correct_id = hashlib.sha256("juice-shop.local|443|old bug".encode()).hexdigest()[:16]
    fresh_finding = {
        "finding_id": correct_id,
        "asset": "juice-shop.local", "port": "443", "title": "Old Bug",
        "description": "", "risk_band": "Medium", "risk_score": 40.0, "cve_id": "",
        "source_scanner": "nuclei", "scan_timestamp": "2026-08-20T00:00:00Z",
    }
    db.record_findings("run-1", [fresh_finding], metric)

    survivor = db.get_findings()[0]
    assert survivor["status"] == "Risk Accepted", (
        "an analyst's Risk Accepted decision on the stale row must survive the merge, not reset to Open"
    )


def test_reconcile_is_a_noop_when_no_duplicates_exist(db_module):
    db = db_module
    removed = db.reconcile_duplicate_keys()
    assert removed == 0


def test_get_setting_returns_default_when_unset(db_module):
    db = db_module
    assert db.get_setting("auto_ticket_min_band") is None
    assert db.get_setting("auto_ticket_min_band", "Critical") == "Critical"


def test_set_setting_then_get_setting_round_trips(db_module):
    db = db_module
    db.set_setting("auto_ticket_min_band", "High")
    assert db.get_setting("auto_ticket_min_band") == "High"


def test_set_setting_overwrites_previous_value(db_module):
    """Regression: this is an UPSERT, not an insert-only -- changing the
    threshold a second time (e.g. Critical -> High -> Medium from the
    Tickets-page UI) must actually take, not silently fail on the
    primary-key conflict or leave the old value in place."""
    db = db_module
    db.set_setting("auto_ticket_min_band", "Critical")
    db.set_setting("auto_ticket_min_band", "Medium")
    assert db.get_setting("auto_ticket_min_band") == "Medium"


def test_ticket_url_survives_reingest(db_module):
    """The core regression for auto-ticketing-after-every-run: a finding
    that already has a real GitHub issue must not lose that link just
    because the same scan ran again and re-ingested it -- INSERT OR
    REPLACE would otherwise null the column out on every re-scan, which
    would make the app forget it already filed a ticket and re-file a
    duplicate one on the very next run."""
    db = db_module
    metric = {"raw_findings": 1, "final_findings": 1, "findings_collapsed": 0, "noise_reduction_pct": 0}

    db.record_findings("run-1", [make_finding()], metric)
    db.mark_ticketed("f1", "https://github.com/org/repo/issues/42")

    # same finding re-detected by a later re-scan
    db.record_findings("run-2", [make_finding()], metric)

    assert db.get_finding("f1")["ticket_url"] == "https://github.com/org/repo/issues/42", (
        "re-ingesting an already-ticketed finding must preserve ticket_url, "
        "not silently clear it back to None"
    )


def test_contributing_scanners_merged_across_runs(db_module):
    """When the same finding is detected by ZAP in run 1 and Nuclei in run 2,
    both scanners must be retained in contributing_scanners so the dashboard
    shows all scanners that reported the vulnerability."""
    db = db_module
    metric = {"raw_findings": 1, "final_findings": 1, "findings_collapsed": 0, "noise_reduction_pct": 0}

    # Run 1: detected by ZAP
    f_zap = make_finding("f1")
    f_zap["source_scanner"] = "zap"
    f_zap["contributing_scanners"] = ["zap"]
    f_zap["dedup_type"] = "unique"
    db.record_findings("run-1", [f_zap], metric)

    f = db.get_finding("f1")
    assert f["contributing_scanners"] == ["zap"]

    # Run 2: same finding detected by Nuclei
    f_nuclei = make_finding("f1")
    f_nuclei["source_scanner"] = "nuclei"
    f_nuclei["contributing_scanners"] = ["nuclei"]
    f_nuclei["dedup_type"] = "unique"
    db.record_findings("run-2", [f_nuclei], metric)

    f = db.get_finding("f1")
    assert "nuclei" in f["contributing_scanners"]
    assert "zap" in f["contributing_scanners"]
    assert f["dedup_type"] == "exact_merge"

