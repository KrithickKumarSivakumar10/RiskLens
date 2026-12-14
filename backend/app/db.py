"""
SQLite persistence layer for findings and their lifecycle.

- `findings` table: persists findings from each pipeline run (run_id + dedup across runs)
- `finding_status` table: tracks status changes (Resolved, False Positive, Risk Accepted, Open)
- All timestamps in UTC ISO8601 so the frontend can age/SLA them

Swap for Postgres/SQLAlchemy before production; this is hackathon-demo-grade SQLite.
"""
import sqlite3
import json
from datetime import datetime, timezone
from pathlib import Path
from contextlib import contextmanager

DB_PATH = Path(__file__).resolve().parent.parent.parent / "findings.db"


@contextmanager
def get_db():
    """Context manager for DB connection — auto-closes."""
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db():
    """Create tables if they don't exist. Safe to call every restart."""
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                finding_id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                asset TEXT NOT NULL,
                port TEXT,
                title TEXT NOT NULL,
                description TEXT,
                risk_band TEXT NOT NULL,
                risk_score REAL NOT NULL,
                cvss_score REAL,
                epss_score REAL,
                kev_listed INTEGER DEFAULT 0,
                cve_id TEXT,
                source_scanner TEXT,
                contributing_scanners TEXT,  -- JSON array as string
                dedup_type TEXT,
                evidence TEXT,
                score_breakdown TEXT,  -- JSON as string
                scan_timestamp TEXT,
                ingested_at TEXT NOT NULL,
                status TEXT DEFAULT 'Open',  -- Open, Resolved, False Positive, Risk Accepted
                status_updated_at TEXT NOT NULL,
                data_source TEXT DEFAULT 'live_scan',  -- 'live_scan' (real tool ran against a real
                -- target) or 'demo_fixture' (bundled sample scanner output) -- surfaced in the UI
                -- so real and demo data are never presented as indistinguishable
                first_seen_at TEXT  -- set ONCE, on this finding's first-ever ingest, and preserved
                -- across every re-ingest after that (same protection pattern as `status` below).
                -- This -- NOT scan_timestamp -- is what SLA countdowns are anchored to. Anchoring
                -- SLA to scan_timestamp was a real bug: that field gets overwritten on every
                -- re-scan, so a Critical vuln open for weeks would show a freshly-reset "2 days
                -- left" the moment it got re-detected, silently hiding how overdue it actually was.
            )
        """)
        # migration: older DB files predate these columns -- add them rather
        # than requiring a fresh findings.db (SQLite has no "ADD COLUMN IF
        # NOT EXISTS", so check pragma first)
        existing_cols = {row["name"] for row in conn.execute("PRAGMA table_info(findings)").fetchall()}
        if "data_source" not in existing_cols:
            conn.execute("ALTER TABLE findings ADD COLUMN data_source TEXT DEFAULT 'live_scan'")
        if "first_seen_at" not in existing_cols:
            conn.execute("ALTER TABLE findings ADD COLUMN first_seen_at TEXT")
            # Backfill: for rows that already exist, the best available
            # approximation of "first seen" is their current scan_timestamp
            # (we have no earlier record) -- one-time, not repeated on
            # future calls since the column exists after this runs once.
            conn.execute("UPDATE findings SET first_seen_at = scan_timestamp WHERE first_seen_at IS NULL")
        if "ticket_url" not in existing_cols:
            # Tracks whether THIS finding already has a real GitHub issue.
            # Auto-ticketing runs after every pipeline run now (not just on
            # manual click), and findings persist + get re-ingested on every
            # re-scan -- without this flag, re-running the same scan would
            # either fire a duplicate issue for the same vuln every time, or
            # need the caller to somehow remember what was already ticketed.
            # NULL = never successfully ticketed; non-NULL = skip it next time.
            conn.execute("ALTER TABLE findings ADD COLUMN ticket_url TEXT")
            conn.execute("ALTER TABLE findings ADD COLUMN ticketed_at TEXT")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS finding_status_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id TEXT NOT NULL,
                old_status TEXT,
                new_status TEXT NOT NULL,
                reason TEXT,
                changed_by TEXT DEFAULT 'system',
                changed_at TEXT NOT NULL,
                FOREIGN KEY (finding_id) REFERENCES findings (finding_id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                raw_findings INTEGER NOT NULL,
                final_findings INTEGER NOT NULL,
                findings_collapsed INTEGER NOT NULL,
                noise_reduction_pct REAL NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        # Plain key/value store for settings that need to change at runtime
        # without a server restart -- currently just the auto-ticketing
        # threshold. Deliberately generic (not a dedicated auto_ticket_repo/
        # auto_ticket_min_band pair of columns) so a future setting doesn't
        # need its own migration.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        """)
        conn.commit()


def get_setting(key: str, default: str = None) -> str:
    with get_db() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return dict(row)["value"] if row else default


def set_setting(key: str, value: str):
    with get_db() as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )
        conn.commit()


def record_findings(run_id: str, findings: list, metric: dict, data_source: str = "live_scan"):
    """Ingest findings from a pipeline run. run_id is a unique identifier (timestamp, UUID, etc.).
    data_source: 'live_scan' for real scanner output uploaded through /scans/upload,
    'demo_fixture' for the bundled sample data run via /scans/run-demo."""
    now_iso = datetime.now(timezone.utc).isoformat()

    with get_db() as conn:
        # record the run metric
        conn.execute("""
            INSERT INTO runs (run_id, raw_findings, final_findings, findings_collapsed, noise_reduction_pct, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            run_id,
            metric.get("raw_findings", 0),
            metric.get("final_findings", 0),
            metric.get("findings_collapsed", 0),
            metric.get("noise_reduction_pct", 0),
            now_iso,
        ))

        # Upsert findings by finding_id, but preserve any status an analyst
        # already set (Resolved / False Positive / Risk Accepted). Without
        # this, re-running the pipeline would silently flip every triaged
        # finding back to "Open" and wipe out the whole point of tracking
        # status in the first place.
        for f in findings:
            existing = conn.execute(
                "SELECT status, status_updated_at, first_seen_at, ticket_url, ticketed_at, contributing_scanners, source_scanner, dedup_type FROM findings WHERE finding_id = ?",
                (f.get("finding_id"),)
            ).fetchone()
            existing_row = dict(existing) if existing else {}
            preserved_status = existing_row.get("status") if existing else "Open"
            preserved_status_updated_at = existing_row.get("status_updated_at") if existing else now_iso
            # SAME preservation pattern as status: set once on first sight,
            # never overwritten by a later re-scan that just re-confirms
            # the same vulnerability is still there. This is what the SLA
            # countdown is anchored to (see slaInfo() in app.js) -- without
            # this, re-running a scan silently resets the clock on every
            # already-open finding.
            preserved_first_seen_at = (
                existing_row.get("first_seen_at") if existing and existing_row.get("first_seen_at")
                else f.get("scan_timestamp") or now_iso
            )
            # SAME preservation pattern again: once a finding has a real
            # ticket, a re-scan that re-detects the same vuln must never
            # clear that (INSERT OR REPLACE would otherwise null it out
            # every time, defeating the whole point of tracking it).
            preserved_ticket_url = existing_row.get("ticket_url") if existing else None
            preserved_ticketed_at = existing_row.get("ticketed_at") if existing else None

            # Merge contributing_scanners with any pre-existing scanners from prior runs in DB
            existing_scanners = []
            if existing:
                raw_cs = existing_row.get("contributing_scanners")
                if raw_cs:
                    try:
                        existing_scanners = json.loads(raw_cs)
                    except Exception:
                        existing_scanners = [raw_cs]
                elif existing_row.get("source_scanner"):
                    existing_scanners = [existing_row["source_scanner"]]

            incoming_scanners = f.get("contributing_scanners") or ([f.get("source_scanner")] if f.get("source_scanner") else [])
            combined_scanners = sorted({s for s in (existing_scanners + incoming_scanners) if s})
            dedup_type = f.get("dedup_type") or ("exact_merge" if len(combined_scanners) > 1 else "unique")
            if len(combined_scanners) > 1 and dedup_type == "unique":
                dedup_type = "exact_merge"

            conn.execute("""
                INSERT OR REPLACE INTO findings (
                    finding_id, run_id, asset, port, title, description,
                    risk_band, risk_score, cvss_score, epss_score, kev_listed, cve_id,
                    source_scanner, contributing_scanners, dedup_type, evidence, score_breakdown,
                    scan_timestamp, ingested_at, status, status_updated_at, data_source, first_seen_at,
                    ticket_url, ticketed_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                f.get("finding_id"),
                run_id,
                f.get("asset"),
                f.get("port"),
                f.get("title"),
                f.get("description"),
                f.get("risk_band"),
                f.get("risk_score"),
                f.get("cvss_score"),
                f.get("epss_score"),
                1 if f.get("kev_listed") else 0,
                f.get("cve_id"),
                f.get("source_scanner"),
                json.dumps(combined_scanners) if combined_scanners else None,
                dedup_type,
                f.get("evidence"),
                json.dumps(f.get("score_breakdown", {})) if f.get("score_breakdown") else None,
                f.get("scan_timestamp"),
                now_iso,
                preserved_status,
                preserved_status_updated_at,
                data_source,
                preserved_first_seen_at,
                preserved_ticket_url,
                preserved_ticketed_at,
            ))
        conn.commit()

    # Self-healing safety net (see reconcile_duplicate_keys docstring) --
    # runs after every ingest so a finding_id/asset mismatch, however it
    # was introduced, never survives past the next pipeline run.
    reconcile_duplicate_keys()


def _deserialize_finding(d: dict) -> dict:
    """JSON-decode the columns that were stored as strings, and normalize
    kev_listed back to a real bool. Shared by get_findings/get_finding so
    the two never drift (a prior bug had only one of them do this)."""
    if d.get("contributing_scanners"):
        if isinstance(d["contributing_scanners"], str):
            try:
                d["contributing_scanners"] = json.loads(d["contributing_scanners"])
            except Exception:
                d["contributing_scanners"] = [d["contributing_scanners"]]
    else:
        d["contributing_scanners"] = [d.get("source_scanner")] if d.get("source_scanner") else []
    if d.get("score_breakdown"):
        if isinstance(d["score_breakdown"], str):
            try:
                d["score_breakdown"] = json.loads(d["score_breakdown"])
            except Exception:
                d["score_breakdown"] = {}
    else:
        d["score_breakdown"] = {}
    d["kev_listed"] = bool(d.get("kev_listed"))
    return d


def get_findings(band: str = None, status: str = None) -> list:
    """Fetch findings, optionally filtered by band or status. Returns dicts."""
    with get_db() as conn:
        query = "SELECT * FROM findings WHERE 1=1"
        params = []
        if band:
            query += " AND risk_band = ?"
            params.append(band)
        if status:
            query += " AND status = ?"
            params.append(status)
        query += " ORDER BY risk_score DESC"

        rows = conn.execute(query, params).fetchall()
        return [_deserialize_finding(dict(row)) for row in rows]


def get_finding(finding_id: str) -> dict:
    """Fetch a single finding by ID."""
    with get_db() as conn:
        row = conn.execute("SELECT * FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
        return _deserialize_finding(dict(row)) if row else None


def update_finding_status(finding_id: str, new_status: str, reason: str = None, changed_by: str = "analyst") -> bool:
    """Update a finding's status. Valid statuses: Open, Resolved, False Positive, Risk Accepted."""
    valid_statuses = ["Open", "Resolved", "False Positive", "Risk Accepted"]
    if new_status not in valid_statuses:
        raise ValueError(f"Invalid status. Must be one of {valid_statuses}")

    now_iso = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        # get old status
        old = conn.execute("SELECT status FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
        if not old:
            return False

        old_status = dict(old)["status"]

        # update finding
        conn.execute(
            "UPDATE findings SET status = ?, status_updated_at = ? WHERE finding_id = ?",
            (new_status, now_iso, finding_id)
        )

        # log the status change
        conn.execute("""
            INSERT INTO finding_status_history (finding_id, old_status, new_status, reason, changed_by, changed_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (finding_id, old_status, new_status, reason, changed_by, now_iso))

        conn.commit()
        return True


def reconcile_duplicate_keys() -> int:
    """Self-healing safety net against a real bug class: a finding_id is a
    hash of (asset, port, CVE-or-title) computed at ingest time and never
    recomputed afterward. If `asset` (or the hashing logic itself) is ever
    changed for an EXISTING row without also updating its finding_id --
    e.g. a manual asset-normalization backfill, or a future edit to the
    normalize_asset() alias list -- that row's primary key silently stops
    matching its own data. A later scan of the same real target then
    computes the (correct) hash fresh, doesn't match the orphaned old key,
    and inserts a second row for a vulnerability that already existed.
    Caught in practice: an earlier asset-normalization backfill left 14
    findings duplicated into 22 phantom rows, undetected until inspected
    directly.

    This reconciles any such duplicates by real-world identity --
    (asset, port, CVE-or-title), same key exact_dedup uses -- keeping
    whichever row's finding_id actually matches a fresh hash of its own
    data, merging in the earliest first_seen_at, the highest-priority
    status, and any ticket_url from the others, then deleting them (with
    their status history re-parented, never dropped). Runs automatically
    at the end of every record_findings() call, so this class of bug
    self-heals on the very next pipeline run no matter what caused it --
    not just the one instance already found and fixed.

    Returns the number of stale duplicate rows removed.
    """
    import hashlib

    def _hash(asset, port, cve_id, title):
        key_vuln = cve_id.strip().upper() if cve_id else title.strip().lower()
        raw = f"{asset.strip().lower()}|{port}|{key_vuln}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    with get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM findings").fetchall()]

        groups = {}
        for r in rows:
            key = (r["asset"].strip().lower(), r["port"],
                   (r["cve_id"] or "").strip().upper() or r["title"].strip().lower())
            groups.setdefault(key, []).append(r)

        removed = 0
        for group in groups.values():
            if len(group) < 2:
                continue

            correct = next(
                (r for r in group if _hash(r["asset"], r["port"], r["cve_id"], r["title"]) == r["finding_id"]),
                None,
            )
            if correct is None:
                # None of the rows hash-match their own data -- don't guess
                # which one is "right"; leave the group alone rather than
                # silently picking a survivor.
                continue

            stale_rows = [r for r in group if r["finding_id"] != correct["finding_id"]]

            all_first_seen = [r["first_seen_at"] for r in group if r["first_seen_at"]]
            earliest_first_seen = min(all_first_seen) if all_first_seen else correct["first_seen_at"]

            status_priority = {"Resolved": 3, "False Positive": 3, "Risk Accepted": 3, "Open": 0}
            best_status_row = max(group, key=lambda r: status_priority.get(r["status"], 0))

            ticketed_row = next((r for r in group if r.get("ticket_url")), None)
            merged_ticket_url = ticketed_row["ticket_url"] if ticketed_row else correct["ticket_url"]
            merged_ticketed_at = ticketed_row["ticketed_at"] if ticketed_row else correct["ticketed_at"]

            all_scanners = set()
            for r in group:
                if r.get("contributing_scanners"):
                    try:
                        all_scanners.update(json.loads(r["contributing_scanners"]))
                    except Exception:
                        all_scanners.add(r["contributing_scanners"])
                elif r.get("source_scanner"):
                    all_scanners.add(r["source_scanner"])
            merged_scanners = sorted(all_scanners) if all_scanners else None

            conn.execute(
                "UPDATE findings SET first_seen_at = ?, status = ?, status_updated_at = ?, "
                "ticket_url = ?, ticketed_at = ?, contributing_scanners = ? WHERE finding_id = ?",
                (earliest_first_seen, best_status_row["status"], best_status_row["status_updated_at"],
                 merged_ticket_url, merged_ticketed_at, json.dumps(merged_scanners) if merged_scanners else None, correct["finding_id"]),
            )
            for stale in stale_rows:
                conn.execute(
                    "UPDATE finding_status_history SET finding_id = ? WHERE finding_id = ?",
                    (correct["finding_id"], stale["finding_id"]),
                )
                conn.execute("DELETE FROM findings WHERE finding_id = ?", (stale["finding_id"],))
                removed += 1

        conn.commit()
        return removed


def mark_ticketed(finding_id: str, ticket_url: str):
    """Record that a finding now has a real GitHub issue -- called after
    any successful ticket creation, manual or automatic, so the other
    path never re-tickets the same finding a second time."""
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        conn.execute(
            "UPDATE findings SET ticket_url = ?, ticketed_at = ? WHERE finding_id = ?",
            (ticket_url, now_iso, finding_id)
        )
        conn.commit()


def get_finding_status_history(finding_id: str) -> list:
    """Fetch the status change history for a finding."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM finding_status_history WHERE finding_id = ? ORDER BY changed_at DESC, id DESC",
            (finding_id,)
        ).fetchall()
        return [dict(row) for row in rows]


def get_metrics() -> dict:
    """Get current metrics from the latest run."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM runs ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
        if row:
            d = dict(row)
            return {
                "raw_findings": d["raw_findings"],
                "final_findings": d["final_findings"],
                "findings_collapsed": d["findings_collapsed"],
                "noise_reduction_pct": d["noise_reduction_pct"],
            }
        return None


def get_metrics_history() -> list:
    """Get metric snapshot from every run."""
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM runs ORDER BY created_at ASC").fetchall()
        return [
            {
                "timestamp": dict(row)["created_at"],
                "raw_findings": dict(row)["raw_findings"],
                "final_findings": dict(row)["final_findings"],
                "findings_collapsed": dict(row)["findings_collapsed"],
                "noise_reduction_pct": dict(row)["noise_reduction_pct"],
            }
            for row in rows
        ]


def clear_all_findings() -> int:
    """Wipe every finding, its status history, and every run's metric
    snapshot -- a full reset back to an empty database.

    Why this exists: findings persist across pipeline re-runs by design
    (that's what lets analyst status survive a re-ingest -- see
    record_findings above), which means the database quietly accumulates
    every test run forever. That's correct behavior day-to-day, but
    before a demo you often want "start from nothing," not "carry
    forward every scan anyone has ever run." This is that reset button.
    Irreversible -- the API layer gates it behind a dedicated
    'manage_data' permission, separate from the routine 'trigger_pipeline'
    permission that just runs scans.
    """
    with get_db() as conn:
        count = conn.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"]
        conn.execute("DELETE FROM finding_status_history")
        conn.execute("DELETE FROM findings")
        conn.execute("DELETE FROM runs")
        conn.commit()
        return count
