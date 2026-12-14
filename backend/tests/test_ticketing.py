"""
Regression tests for GitHub auto-ticketing (app/ticketing/github_ticket.py).

Covers a real bug caught while wiring up a live token: a bad repo name
(or expired token, or insufficient scope) crashed the *entire* ticket
batch with an unhandled 500 instead of reporting a clean per-finding
error. GitHub's API returning 404 for a nonexistent/inaccessible repo,
401 for a bad token, or 403 for missing scope must all degrade to a
readable error in the response, not an exception.
"""
import pathlib
import sys
from unittest.mock import patch, MagicMock

import requests

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from app.ticketing.github_ticket import create_github_issue, assign_owner, SLA_DAYS, normalize_repo, auto_ticket_top_n

FINDING = {
    "finding_id": "abc123",
    "title": "SQL Injection",
    "asset": "juice-shop.local",
    "port": "3000",
    "risk_band": "Critical",
    "risk_score": 94.0,
    "cve_id": "CVE-2023-30846",
    "cvss_score": 9.8,
    "epss_score": 0.022,
    "kev_listed": False,
    "source_scanner": "zap",
    "description": "SQL injection via email parameter.",
    "evidence": "email=' OR 1=1--",
    "score_breakdown": {"confirmed_by": ["zap", "nuclei"]},
}


def _fake_response(status_code):
    resp = MagicMock()
    resp.status_code = status_code
    resp.raise_for_status.side_effect = requests.HTTPError(response=resp)
    return resp


def test_no_token_returns_dry_run_without_network_call(monkeypatch):
    # Regression: this test passes token=None expecting the dry-run path,
    # but create_github_issue falls back to os.environ["GITHUB_TICKET_TOKEN"]
    # when token is falsy -- so if that env var happens to be set on the
    # machine running the suite (e.g. left over from testing real ticket
    # creation), this test silently stopped testing dry-run at all and
    # instead let a REAL request.post go out to GitHub's API using a REAL
    # token, undetected, on every test run. Caught in practice: the mock
    # assertion failed with an actual outbound call recorded, real token
    # and all. monkeypatch.delenv makes the test's environment deterministic
    # regardless of what's set on whatever machine happens to run it.
    monkeypatch.delenv("GITHUB_TICKET_TOKEN", raising=False)
    with patch("app.ticketing.github_ticket.requests.post") as mock_post:
        result = create_github_issue(FINDING, repo="org/repo", token=None)
    mock_post.assert_not_called()
    assert result["dry_run"] is True
    assert "would_post" in result


def test_nonexistent_repo_returns_clean_error_not_exception():
    with patch("app.ticketing.github_ticket.requests.post", return_value=_fake_response(404)):
        result = create_github_issue(FINDING, repo="placeholder/placeholder", token="fake-token")
    assert result["dry_run"] is False
    assert result["http_status"] == 404
    assert "not found" in result["error"].lower()


def test_expired_token_returns_clean_error():
    with patch("app.ticketing.github_ticket.requests.post", return_value=_fake_response(401)):
        result = create_github_issue(FINDING, repo="org/repo", token="expired-token")
    assert result["http_status"] == 401
    assert "invalid" in result["error"].lower() or "expired" in result["error"].lower()


def test_missing_scope_returns_clean_error():
    with patch("app.ticketing.github_ticket.requests.post", return_value=_fake_response(403)):
        result = create_github_issue(FINDING, repo="org/repo", token="read-only-token")
    assert result["http_status"] == 403
    assert "permission" in result["error"].lower()


def test_successful_creation_returns_real_url():
    ok_response = MagicMock()
    ok_response.raise_for_status.return_value = None
    ok_response.json.return_value = {"html_url": "https://github.com/org/repo/issues/1"}
    with patch("app.ticketing.github_ticket.requests.post", return_value=ok_response):
        result = create_github_issue(FINDING, repo="org/repo", token="real-token")
    assert result["dry_run"] is False
    assert result["url"] == "https://github.com/org/repo/issues/1"
    assert "error" not in result


def test_critical_finding_gets_2_day_sla():
    assert SLA_DAYS["Critical"] == 2


def test_normalize_repo_accepts_plain_owner_slash_repo():
    assert normalize_repo("pragz-garden/ticketing") == "pragz-garden/ticketing"


def test_normalize_repo_strips_https_url_and_git_suffix():
    # regression: this exact string, pasted straight from a browser
    # address bar, made every ticket fail with a confusing "repo not
    # found" even though the repo was completely valid.
    assert normalize_repo("https://github.com/pragz-garden/ticketing.git") == "pragz-garden/ticketing"


def test_normalize_repo_strips_https_url_without_git_suffix():
    assert normalize_repo("https://github.com/pragz-garden/ticketing") == "pragz-garden/ticketing"


def test_normalize_repo_strips_ssh_form():
    assert normalize_repo("git@github.com:pragz-garden/ticketing.git") == "pragz-garden/ticketing"


def test_normalize_repo_tolerates_surrounding_whitespace():
    assert normalize_repo("  pragz-garden/ticketing  ") == "pragz-garden/ticketing"


def test_create_github_issue_normalizes_repo_before_posting():
    # end-to-end: paste the full URL into create_github_issue itself and
    # confirm the actual outbound request hits the right API path.
    captured_url = {}

    def fake_post(url, headers, json, timeout):
        captured_url["url"] = url
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        resp.json.return_value = {"html_url": "https://github.com/pragz-garden/ticketing/issues/1"}
        return resp

    with patch("app.ticketing.github_ticket.requests.post", side_effect=fake_post):
        create_github_issue(FINDING, repo="https://github.com/pragz-garden/ticketing.git", token="real-token")

    assert captured_url["url"] == "https://api.github.com/repos/pragz-garden/ticketing/issues"


def test_asset_naming_convention_routes_owner():
    assert assign_owner("juice-shop.local") == "team-appsec-demo"
    assert assign_owner("payments-api-01") == "team-payments"
    assert assign_owner("some-random-host") == "team-triage"


def _ok_post(url, headers, json, timeout):
    resp = MagicMock()
    resp.raise_for_status.return_value = None
    resp.json.return_value = {"html_url": f"https://github.com/org/repo/issues/{json['title'][:1]}"}
    return resp


def test_auto_ticket_skips_findings_that_already_have_a_ticket_url():
    # Regression for auto-ticketing firing after every pipeline run: a
    # finding that was already ticketed on a previous run must not get a
    # second, duplicate GitHub issue just because the same scan ran again.
    findings = [
        {**FINDING, "finding_id": "already-ticketed", "risk_band": "Critical", "ticket_url": "https://github.com/org/repo/issues/1"},
        {**FINDING, "finding_id": "brand-new", "risk_band": "Critical", "ticket_url": None},
    ]
    with patch("app.ticketing.github_ticket.requests.post", side_effect=_ok_post):
        results = auto_ticket_top_n(findings, repo="org/repo", n=10, min_band="Critical", skip_already_ticketed=True)
    assert [r["finding_id"] for r in results] == ["brand-new"]


def test_auto_ticket_skip_already_ticketed_can_be_disabled():
    # The manual "ticket my hand-picked selection" path deliberately
    # overrides the safety net -- an explicit user choice should never be
    # silently dropped just because a finding already has a ticket.
    findings = [{**FINDING, "finding_id": "already-ticketed", "risk_band": "Critical", "ticket_url": "https://github.com/org/repo/issues/1"}]
    with patch("app.ticketing.github_ticket.requests.post", side_effect=_ok_post):
        results = auto_ticket_top_n(findings, repo="org/repo", n=10, min_band="Critical", skip_already_ticketed=False)
    assert [r["finding_id"] for r in results] == ["already-ticketed"]


def test_auto_ticket_respects_min_band_and_n_cap():
    findings = [
        {**FINDING, "finding_id": "c1", "risk_band": "Critical", "ticket_url": None},
        {**FINDING, "finding_id": "h1", "risk_band": "High", "ticket_url": None},
        {**FINDING, "finding_id": "l1", "risk_band": "Low", "ticket_url": None},
    ]
    with patch("app.ticketing.github_ticket.requests.post", side_effect=_ok_post):
        results = auto_ticket_top_n(findings, repo="org/repo", n=10, min_band="High", skip_already_ticketed=True)
    assert {r["finding_id"] for r in results} == {"c1", "h1"}


def test_owner_is_expressed_as_label_not_assignee():
    # regression: GitHub's `assignees` field only accepts real usernames
    # who are repo collaborators -- posting a synthetic team-routing
    # string like "team-appsec-demo" there gets a 422 from GitHub's API
    # (confirmed against the live API). Ownership must ride as a label,
    # and `assignees` must always be empty since we never have a real
    # GitHub username to put there.
    captured = {}

    def fake_post(url, headers, json, timeout):
        captured.update(json)
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        resp.json.return_value = {"html_url": "https://github.com/org/repo/issues/1"}
        return resp

    with patch("app.ticketing.github_ticket.requests.post", side_effect=fake_post):
        create_github_issue(FINDING, repo="org/repo", token="real-token")

    assert captured["assignees"] == []
    assert any(label.startswith("owner:team-appsec-demo") for label in captured["labels"])
