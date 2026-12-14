# RiskLens

Risk prioritization and deduplication for security scanner output. RiskLens turns overlapping findings from several scanners into one ranked, ticket-ready list.

Built by an 8-member team for the Cognizant NPN Cybersecurity 2027 hackathon.

## How it works

```
Scanner output → Parse → Normalize → Deduplicate → Enrich → Score (0-100) → Rank → Ticket → Dashboard
```

- **Parsers** for OWASP ZAP (JSON), Nuclei (JSONL), Nmap (XML) and OpenVAS (XML)
- **Deduplication**: exact matching, then TF-IDF cosine similarity within the same asset and port
- **Enrichment** with CISA KEV, CVSS and EPSS, with caching
- **Explainable scoring** with a per-finding score breakdown
- **Dashboard** with triage status, SLA tracking, CSV export and GitHub Issue creation

On the bundled synthetic fixtures, 11 raw findings reduce to 8 (27.3% noise reduction).

## Tech stack

Python, FastAPI, SQLite, and a dashboard in plain HTML, CSS and JavaScript.

## Quick start

```bash
git clone https://github.com/KrithickKumarSivakumar10/RiskLens.git
cd RiskLens/backend
python -m venv venv
source venv/bin/activate        # Windows: .\venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn app.main:app --port 8000
```

Open http://localhost:8000 and sign in with `admin1` / `changeme`. Go to **Run Pipeline** and load the demo fixtures.

To run the pipeline from the command line instead:

```bash
python -m app.pipeline
```

## Configuration (optional)

| Variable | Purpose |
|---|---|
| `NVD_API_KEY` | Live CVSS lookups from NVD |
| `GITHUB_TICKET_TOKEN` | Creates real GitHub Issues; without it, ticketing is a dry run |

## Limitations

This is a hackathon prototype, not production software.

- Demo users are stored in memory with plaintext passwords
- The fuzzy-match threshold was tuned on only 7 labeled pairs
- Ticket owner routing is a simple hostname-prefix match
- Bundled threat-intel cache is offline demo data

Only scan systems you own or are authorised to test.
