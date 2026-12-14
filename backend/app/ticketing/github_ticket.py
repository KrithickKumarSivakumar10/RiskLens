"""
Auto-ticketing: turns a scored, ranked finding into a GitHub Issue with
an owner and an SLA, using least-privilege API access (a fine-grained
PAT scoped to Issues:write on ONE demo repo only — never a
classic/all-repo token).

SLA/owner logic (interview answer for Member 5):
  - SLA is derived from risk_band, mirroring common enterprise vuln-mgmt
    policy (e.g. Critical=48h, High=7d, Medium=30d, Low=90d) — not from
    raw CVSS, so it already reflects EPSS/KEV context.
  - Owner is derived from the asset naming convention (team prefix in
    the hostname/asset tag, e.g. "payments-api-01" -> payments team).
    Falls back to a default triage owner if no convention match.
"""
import os
import re
import requests

SLA_DAYS = {"Critical": 2, "High": 7, "Medium": 30, "Low": 90}

# Accepts "owner/repo" as-is, but also whatever someone naturally pastes
# from their browser or `git clone` -- the full https URL (with or
# without a trailing .git), or the git@ SSH form. Observed in practice:
# a user pasted "https://github.com/pragz-garden/ticketing.git" into the
# repo field and every ticket failed with a confusing "repo not found"
# even though the repo was completely fine -- the URL was just never
# reduced to the "owner/repo" shape the GitHub API actually needs.
_REPO_URL_RE = re.compile(
    r"^(?:https?://github\.com/|git@github\.com:)?([^/]+/[^/]+?)(?:\.git)?/?$"
)


def normalize_repo(repo: str) -> str:
    """'https://github.com/org/repo.git' / 'git@github.com:org/repo.git' /
    'org/repo' -> always 'org/repo'. Returns the input unchanged if it
    doesn't match any recognized shape, so a genuinely malformed value
    still surfaces as a clear GitHub 404 rather than being silently
    swallowed here."""
    repo = repo.strip()
    m = _REPO_URL_RE.match(repo)
    return m.group(1) if m else repo

# naive convention: "<team>-<service>-<n>" -> team. Replace with a real
# CMDB/asset-inventory lookup in production; this is a placeholder that's
# good enough to demo owner-routing logic.
TEAM_PREFIXES = {
    "payments": "team-payments",
    "juice-shop": "team-appsec-demo",
    "auth": "team-identity",
}
DEFAULT_OWNER = "team-triage"

GITHUB_API = "https://api.github.com"


def assign_owner(asset: str) -> str:
    asset_lc = asset.lower()
    for prefix, team in TEAM_PREFIXES.items():
        if prefix in asset_lc:
            return team
    return DEFAULT_OWNER


def build_ticket_body(f: dict) -> str:
    bd = f.get("score_breakdown", {})
    port_suffix = f":{f.get('port')}" if f.get("port") else ""
    lines = [
        f"**Risk score:** {f['risk_score']} / 100  (**{f['risk_band']}**)",
        f"**Asset:** `{f['asset']}{port_suffix}`",
        f"**CVE:** {f.get('cve_id') or '_none mapped_'}",
        f"**Confirmed by:** {', '.join(bd.get('confirmed_by', [f['source_scanner']]))}",
        "",
        "**Why this score (breakdown):**",
        f"- CVSS: {f.get('cvss_score')} (source: {bd.get('cvss_source')})",
        f"- EPSS: {f.get('epss_score')} (source: {bd.get('epss_source', 'first.org')})",
        f"- CISA KEV listed: {f.get('kev_listed')} (bonus: +{bd.get('kev_bonus', 0)})",
        f"- Multi-scanner confirmation bonus: +{bd.get('multi_scanner_bonus', 0)}",
        f"- Asset criticality multiplier: x{bd.get('criticality_multiplier', 1.0)}",
        "",
        "**Description:**",
        f.get("description", ""),
        "",
        "**Evidence:**",
        f"```\n{f.get('evidence','')[:500]}\n```",
    ]
    return "\n".join(lines)


def create_github_issue(f: dict, repo: str, token: str | None = None) -> dict:
    """
    repo: "org/repo". token: fine-grained PAT with Issues:write on that
    repo ONLY, read from env GITHUB_TICKET_TOKEN if not passed explicitly
    — never hardcode it.
    """
    token = token or os.environ.get("GITHUB_TICKET_TOKEN")
    repo = normalize_repo(repo)
    owner_team = assign_owner(f["asset"])
    sla_days = SLA_DAYS.get(f["risk_band"], 30)

    payload = {
        "title": f"[{f['risk_band']}][{f['risk_score']}] {f['title']} — {f['asset']}",
        "body": build_ticket_body(f),
        # GitHub's `assignees` field only accepts real GitHub usernames who
        # are actual collaborators on the repo -- it rejects a synthetic
        # team-routing string like "team-appsec-demo" with a 422
        # (confirmed in practice). `assign_owner()`'s output is meant for a
        # real ticketing system's team field (Jira, ServiceNow, PagerDuty),
        # not GitHub's assignee model, so it's expressed as a LABEL here
        # instead -- labels accept arbitrary text with no such validation.
        "labels": [f"risk:{f['risk_band'].lower()}", f"sla:{sla_days}d",
                   f"owner:{owner_team}", "auto-ticketed"],
        "assignees": [],
    }

    if not token:
        # no token configured (e.g. running the pipeline locally without
        # ticketing set up) -> return what WOULD be sent, don't fail the run
        return {"dry_run": True, "would_post": payload, "sla_days": sla_days, "owner": owner_team}

    try:
        resp = requests.post(
            f"{GITHUB_API}/repos/{repo}/issues",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
            json=payload,
            timeout=8,
        )
        resp.raise_for_status()
    except requests.RequestException as e:
        # A bad repo name, insufficient token scope, expired token, or
        # GitHub being briefly unreachable must surface as a clear,
        # per-finding error -- not blow up the whole ticket-creation
        # request with a raw 500 and an unhandled traceback (observed in
        # practice: a nonexistent repo crashed the entire batch instead
        # of reporting "this one finding failed, here's why").
        status = getattr(getattr(e, "response", None), "status_code", None)
        reason = {
            404: "repo not found, or the token doesn't have access to it",
            401: "token is invalid or expired",
            403: "token lacks Issues:write permission on this repo",
        }.get(status, str(e))
        return {"dry_run": False, "error": reason, "http_status": status, "sla_days": sla_days, "owner": owner_team}

    issue = resp.json()
    return {"dry_run": False, "url": issue.get("html_url"), "sla_days": sla_days, "owner": owner_team}


def auto_ticket_top_n(findings: list[dict], repo: str, n: int = 10, min_band: str = "Medium",
                       skip_already_ticketed: bool = True) -> list[dict]:
    """Only auto-ticket what's actually worth a human's time — top N findings
    at or above min_band, not every single finding in the pipeline.

    skip_already_ticketed=True (the default) also excludes any finding that
    already has a ticket_url from a previous run -- required now that
    ticketing can fire automatically after every scan; without this, the
    same still-open vuln would get a brand new duplicate GitHub issue on
    every single re-scan. The manual "create tickets for my selection"
    path passes False deliberately, since a user hand-picking findings in
    the UI is making an explicit choice that should never be silently
    overridden by this safety net."""
    band_rank = {"Critical": 3, "High": 2, "Medium": 1, "Low": 0}
    threshold = band_rank[min_band]
    eligible = [f for f in findings if band_rank.get(f["risk_band"], 0) >= threshold]
    if skip_already_ticketed:
        eligible = [f for f in eligible if not f.get("ticket_url")]
    eligible = eligible[:n]

    results = []
    for f in eligible:
        ticket = create_github_issue(f, repo)
        results.append({"finding_id": f["finding_id"], "title": f["title"], **ticket})
    return results
