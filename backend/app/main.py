"""
FastAPI app — REST layer over pipeline.py, backed by SQLite persistence.

Run: uvicorn app.main:app --reload --port 8000
Requires: pip install fastapi uvicorn python-multipart  (see requirements.txt)

Endpoints:
  POST /auth/login                 -> {token}
  POST /scans/upload                (multipart: zap_file?, nuclei_file?, nmap_file?, openvas_file?) -> triggers pipeline, admin only
  POST /scans/run-demo              -> one-click run against the bundled fixtures, admin only
  GET  /findings                    -> ranked findings (+ ?band=Critical filter), analyst+
  GET  /findings/{finding_id}       -> single finding with full score_breakdown
  GET  /findings/{finding_id}/status-history -> status change history for a finding
  POST /findings/{finding_id}/status -> update finding status (Resolved, False Positive, etc.), analyst+
  GET  /metrics/noise-reduction     -> before/after metric from the last run
  GET  /metrics/history             -> metric snapshot from every run (persisted in DB)
  POST /tickets/create              -> manually ticket findings, admin only
                                        (explicit finding_ids[] OR top-N/min_band)
  GET  /settings/auto-ticket        -> current auto-ticketing config, admin only
  POST /settings/auto-ticket        -> change repo/min_band/max/enabled, admin only
                                        (takes effect on the next run, no restart)
  DELETE /findings                  -> wipe ALL findings/history/run-metrics, admin only
                                        (irreversible -- for resetting to a clean slate before a demo)

Auto-ticketing (live-configurable from the Tickets page, seeded from env):
  Once a repo is set (AUTO_TICKET_REPO env var seeds it on first run
  against a fresh DB; POST /settings/auto-ticket overrides it live from
  then on), every /scans/upload or /scans/run-demo call automatically
  files a GitHub issue for every OPEN finding at/above the current
  min_band (default "Critical") that doesn't already have one -- ticket
  creation becomes a step of the pipeline itself, matching the hackathon
  spec's "Score & rank... then auto-ticket" wording literally, instead of
  a separate manual click. `max` caps how many fire in one run (default
  20). Clear the repo (or set enabled=false) to keep ticketing fully
  manual -- nothing else about /scans/* changes either way.
"""
import os
import shutil
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, UploadFile, File, Depends, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.pipeline import run_pipeline, run_full_pipeline, save_output, FIXTURES
from app.auth.auth import login as auth_login, verify_token, has_permission
from app.ticketing.github_ticket import auto_ticket_top_n, create_github_issue, normalize_repo
from app import db

# ---------------------------------------------------------------------
# Auto-ticketing config -- lives in the `settings` DB table so it can be
# changed live from the dashboard (Tickets page) with no server restart.
# Env vars below are only the SEED used the very first time the app runs
# against a fresh DB (or after a value is deleted); once a setting exists
# in the DB it's the source of truth from then on, even across restarts.
# Unset/empty repo = auto-ticketing is simply off (every /scans/* call
# still works exactly as before, tickets stay a manual Tickets-page
# action). This mirrors the spec's Activity 4 wording ("Score & rank...
# then auto-ticket" / "Auto-generated tickets") literally: ticket
# creation is a step of the pipeline itself, not a separate action a
# human has to remember -- and now the threshold for it is adjustable
# without redeploying anything.
# ---------------------------------------------------------------------
_AUTO_TICKET_DEFAULTS = {
    "auto_ticket_repo": os.environ.get("AUTO_TICKET_REPO", ""),
    "auto_ticket_min_band": os.environ.get("AUTO_TICKET_MIN_BAND", "Critical"),
    "auto_ticket_max": os.environ.get("AUTO_TICKET_MAX", "20"),
    "auto_ticket_enabled": "true",
}
_VALID_BANDS = {"Critical", "High", "Medium", "Low"}

app = FastAPI(title="Risk Prioritization & Deduplication API")
app.add_middleware(
    CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
)

# Initialize DB on startup
db.init_db()
for _k, _v in _AUTO_TICKET_DEFAULTS.items():
    if db.get_setting(_k) is None:
        db.set_setting(_k, _v)


def get_auto_ticket_settings() -> dict:
    """Current live auto-ticket config, read fresh from the DB every call
    (not cached) so a change made through the dashboard takes effect on
    the very next pipeline run, no restart."""
    repo = db.get_setting("auto_ticket_repo", "")
    return {
        "enabled": db.get_setting("auto_ticket_enabled", "true") == "true" and bool(repo),
        "repo": repo,
        "min_band": db.get_setting("auto_ticket_min_band", "Critical"),
        "max": int(db.get_setting("auto_ticket_max", "20")),
    }


class AutoTicketSettingsBody(BaseModel):
    enabled: Optional[bool] = None
    repo: Optional[str] = None
    min_band: Optional[str] = None
    max: Optional[int] = None


class LoginBody(BaseModel):
    username: str
    password: str


class TicketBody(BaseModel):
    repo: str
    n: int = 10
    min_band: str = "High"
    finding_ids: Optional[list[str]] = None  # if set, ticket exactly these
    # findings (e.g. a hand-picked selection from the dashboard table)
    # instead of the top-N/min_band cutoff.


class StatusUpdateBody(BaseModel):
    status: str  # Open, Resolved, False Positive, Risk Accepted
    reason: Optional[str] = None


def require_permission(permission: str):
    def _dep(authorization: Optional[str] = Header(None)):
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "Missing bearer token")
        token = authorization.removeprefix("Bearer ").strip()
        claims = verify_token(token)
        if not claims:
            raise HTTPException(401, "Invalid or expired token")
        if not has_permission(token, permission):
            raise HTTPException(403, f"Role '{claims.get('role')}' lacks '{permission}'")
        return claims
    return _dep


def _auto_ticket_after_run() -> dict:
    """Fires right after a pipeline run persists its findings. Tickets
    every OPEN finding at/above the current min_band setting that doesn't
    already have a ticket_url from a previous run -- so re-running the
    same scan never creates a duplicate issue for a vuln that's already
    tracked. Settings are read live from the DB (see get_auto_ticket_settings)
    so a change made on the Tickets page applies to the very next run.
    Never raises, so a ticketing hiccup (bad token, GitHub down) never
    fails the scan itself."""
    cfg = get_auto_ticket_settings()
    if not cfg["enabled"]:
        return {"enabled": False}
    try:
        open_findings = db.get_findings(status="Open")
        tickets = auto_ticket_top_n(
            open_findings, repo=cfg["repo"], n=cfg["max"],
            min_band=cfg["min_band"], skip_already_ticketed=True,
        )
        for t in tickets:
            if t.get("url"):
                db.mark_ticketed(t["finding_id"], t["url"])
        succeeded = sum(1 for t in tickets if t.get("url"))
        return {"enabled": True, "created": succeeded, "attempted": len(tickets), "tickets": tickets,
                "min_band": cfg["min_band"]}
    except Exception as e:
        return {"enabled": True, "created": 0, "attempted": 0, "tickets": [], "error": str(e)}


@app.post("/auth/login")
def login(body: LoginBody):
    token = auth_login(body.username, body.password)
    if not token:
        raise HTTPException(401, "Invalid credentials")
    return {"token": token}


@app.post("/scans/upload")
async def upload_scans(
    zap_file: Optional[UploadFile] = File(None),
    nuclei_file: Optional[UploadFile] = File(None),
    nmap_file: Optional[UploadFile] = File(None),
    openvas_file: Optional[UploadFile] = File(None),
    claims=Depends(require_permission("trigger_pipeline")),
):
    if not any([zap_file, nuclei_file, nmap_file, openvas_file]):
        raise HTTPException(400, "Upload at least one scanner output file")

    with tempfile.TemporaryDirectory() as tmp:
        paths = {}
        for key, upload in [("zap", zap_file), ("nuclei", nuclei_file), ("nmap", nmap_file), ("openvas", openvas_file)]:
            if upload:
                p = Path(tmp) / upload.filename
                with open(p, "wb") as out:
                    shutil.copyfileobj(upload.file, out)
                paths[key] = str(p)

        result = run_pipeline(
            zap_path=paths.get("zap"), nuclei_path=paths.get("nuclei"), nmap_path=paths.get("nmap"),
            openvas_path=paths.get("openvas"),
        )
        save_output(result)
        run_id = str(uuid.uuid4())
        db.record_findings(run_id, result["findings"], result["metric"], data_source="live_scan")

    ticketing = _auto_ticket_after_run()
    return {"metric": result["metric"], "finding_count": len(result["findings"]), "ticketing": ticketing}


@app.post("/scans/run-demo")
def run_demo(scale: Optional[str] = "quick", claims=Depends(require_permission("trigger_pipeline"))):
    """One-click run against bundled scan fixtures (quick) or full multi-target enterprise dataset (full)."""
    if scale == "full":
        result = run_full_pipeline()
        source = "enterprise_dataset"
    else:
        result = run_pipeline(
            zap_path=str(FIXTURES / "zap_report.json"),
            nuclei_path=str(FIXTURES / "nuclei_report.jsonl"),
            nmap_path=str(FIXTURES / "nmap_report.xml"),
            openvas_path=str(FIXTURES / "openvas_report.xml") if (FIXTURES / "openvas_report.xml").exists() else None,
        )
        source = "demo_fixture"
    save_output(result)
    run_id = str(uuid.uuid4())
    db.record_findings(run_id, result["findings"], result["metric"], data_source=source)
    ticketing = _auto_ticket_after_run()
    return {"metric": result["metric"], "finding_count": len(result["findings"]), "ticketing": ticketing}


@app.get("/findings")
def get_findings(band: Optional[str] = None, status: Optional[str] = None, claims=Depends(require_permission("view_findings"))):
    """Get all findings, optionally filtered by risk band or status."""
    findings = db.get_findings(band=band, status=status)
    if not findings:
        # don't 404 if DB is empty, just return empty list
        findings = []
    return {"count": len(findings), "findings": findings}


@app.get("/findings/{finding_id}")
def get_finding(finding_id: str, claims=Depends(require_permission("view_findings"))):
    """Get a single finding with full details."""
    f = db.get_finding(finding_id)
    if not f:
        raise HTTPException(404, "finding_id not found")
    return f


@app.get("/findings/{finding_id}/status-history")
def get_status_history(finding_id: str, claims=Depends(require_permission("view_findings"))):
    """Get the status change history for a finding."""
    # verify finding exists
    if not db.get_finding(finding_id):
        raise HTTPException(404, "finding_id not found")
    history = db.get_finding_status_history(finding_id)
    return {"history": history}


@app.post("/findings/{finding_id}/status")
def update_status(
    finding_id: str,
    body: StatusUpdateBody,
    claims=Depends(require_permission("view_findings"))
):
    """Update a finding's status (Resolved, False Positive, Risk Accepted, Open)."""
    try:
        ok = db.update_finding_status(
            finding_id,
            body.status,
            reason=body.reason,
            changed_by=claims.get("username", "analyst")
        )
        if not ok:
            raise HTTPException(404, "finding_id not found")
        return {"status": body.status, "finding_id": finding_id}
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/metrics/noise-reduction")
def get_metric(claims=Depends(require_permission("view_findings"))):
    """Get the metric from the latest pipeline run."""
    metric = db.get_metrics()
    if not metric:
        raise HTTPException(404, "No pipeline run yet")
    return metric


@app.get("/metrics/history")
def get_metric_history(claims=Depends(require_permission("view_findings"))):
    """Every run's metric snapshot from all time (persisted in DB),
    oldest first — powers the trend view on the dashboard."""
    history = db.get_metrics_history()
    return {"history": history}


@app.post("/tickets/create")
def create_tickets(body: TicketBody, claims=Depends(require_permission("create_ticket"))):
    """Create GitHub tickets for findings."""
    all_findings = db.get_findings()
    if not all_findings:
        raise HTTPException(404, "No findings in database yet")

    if body.finding_ids:
        by_id = {f["finding_id"]: f for f in all_findings}
        missing = [fid for fid in body.finding_ids if fid not in by_id]
        if missing:
            raise HTTPException(400, f"Unknown finding_id(s): {missing}")
        tickets = []
        for fid in body.finding_ids:
            f = by_id[fid]
            ticket = create_github_issue(f, body.repo)
            tickets.append({"finding_id": f["finding_id"], "title": f["title"], **ticket})
    else:
        # A hand-picked selection (finding_ids above) is a deliberate
        # override and always fires, even for an already-ticketed
        # finding -- but this top-N/min_band path is the same kind of
        # "just ticket what's worth it" sweep the auto-run does, so it
        # gets the same duplicate-prevention.
        tickets = auto_ticket_top_n(
            all_findings, repo=body.repo, n=body.n, min_band=body.min_band,
            skip_already_ticketed=True,
        )
    for t in tickets:
        if t.get("url"):
            db.mark_ticketed(t["finding_id"], t["url"])
    # `len(tickets)` counts every ATTEMPT, not every success -- a bad repo
    # name, expired token, or GitHub validation error still produces a
    # ticket dict (with an "error" key, no "url"), so counting the list
    # length silently reported "N created" even when every single one
    # had failed. Count only the ones that actually got a real URL back.
    succeeded = sum(1 for t in tickets if t.get("url"))
    return {"created": succeeded, "attempted": len(tickets), "tickets": tickets}


@app.get("/settings/auto-ticket")
def get_auto_ticket_config(claims=Depends(require_permission("create_ticket"))):
    """Current auto-ticketing config -- powers the Tickets-page settings
    panel so the threshold/repo/on-off state shown always matches what
    the next pipeline run will actually do."""
    return get_auto_ticket_settings()


@app.post("/settings/auto-ticket")
def update_auto_ticket_config(body: AutoTicketSettingsBody, claims=Depends(require_permission("create_ticket"))):
    """Change the auto-ticketing threshold/repo/on-off state. Takes effect
    on the very next pipeline run -- no server restart needed, unlike the
    AUTO_TICKET_* env vars this now overrides."""
    if body.min_band is not None and body.min_band not in _VALID_BANDS:
        raise HTTPException(400, f"min_band must be one of {sorted(_VALID_BANDS)}")
    if body.max is not None and body.max < 1:
        raise HTTPException(400, "max must be at least 1")
    if body.repo is not None:
        db.set_setting("auto_ticket_repo", normalize_repo(body.repo) if body.repo else "")
    if body.min_band is not None:
        db.set_setting("auto_ticket_min_band", body.min_band)
    if body.max is not None:
        db.set_setting("auto_ticket_max", str(body.max))
    if body.enabled is not None:
        db.set_setting("auto_ticket_enabled", "true" if body.enabled else "false")
    return get_auto_ticket_settings()


@app.delete("/findings")
def clear_findings(claims=Depends(require_permission("manage_data"))):
    """Wipe every finding, status-history entry, and run-metric snapshot.

    Findings persist across pipeline re-runs by design (so analyst status
    survives a re-ingest) -- which means the database quietly accumulates
    every test run forever. Correct day-to-day, but before a demo you
    often want a genuinely clean slate rather than every prior scan's
    findings still mixed in. Irreversible, admin-only.
    """
    cleared_count = db.clear_all_findings()
    return {"cleared": cleared_count}


@app.get("/health")
def health():
    return {"status": "ok"}


# ---------------------------------------------------------------------
# Static web dashboard (dashboard/web/) — mounted LAST so it never
# shadows the API routes above. Serving it from this same FastAPI app
# means the whole demo is one command: `uvicorn app.main:app --port 8000`
# opens both the API and the UI at http://localhost:8000/.
# ---------------------------------------------------------------------
class NoCacheStaticFiles(StaticFiles):
    """Plain StaticFiles has no Cache-Control header, which leaves browsers
    free to apply their own heuristic caching -- observed in practice to
    silently serve a stale app.js/styles.css after a redeploy, with no
    conditional-GET revalidation at all. `no-cache` (NOT no-store) still
    lets the browser keep a local copy but forces an ETag revalidation
    round-trip on every load, so a genuinely unchanged file still gets a
    fast 304 -- it just guarantees a changed file is never served stale
    silently, which matters most exactly when it would be worst: mid-demo,
    after a last-minute fix, in front of judges."""
    def file_response(self, *args, **kwargs):
        resp = super().file_response(*args, **kwargs)
        resp.headers["Cache-Control"] = "no-cache"
        return resp


_WEB_DIR = Path(__file__).resolve().parent.parent.parent / "dashboard" / "web"
if _WEB_DIR.exists():
    app.mount("/", NoCacheStaticFiles(directory=str(_WEB_DIR), html=True), name="web")
