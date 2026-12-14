"""
Streamlit dashboard — the fastest path to a demoable UI (Member 6's
deliverable). Talks to the FastAPI backend over HTTP so the backend
stays the single source of truth.

Run: streamlit run dashboard/streamlit_app.py
Requires: pip install streamlit requests pandas plotly
By default expects the API at http://localhost:8000 — override with
the API_BASE env var if it's running elsewhere.
"""
import os
import requests
import pandas as pd
import streamlit as st
import plotly.express as px

API_BASE = os.environ.get("API_BASE", "http://localhost:8000")

st.set_page_config(page_title="Risk Prioritization Dashboard", layout="wide")
st.title("🛡️ Risk Prioritization & Deduplication")
st.caption("Normalized, deduplicated, threat-intel-scored findings — ticket-ready.")

# ---------- auth ----------
if "token" not in st.session_state:
    st.session_state.token = None

with st.sidebar:
    st.subheader("Login")
    if not st.session_state.token:
        u = st.text_input("Username", value="admin1")
        p = st.text_input("Password", value="changeme", type="password")
        if st.button("Log in"):
            r = requests.post(f"{API_BASE}/auth/login", json={"username": u, "password": p})
            if r.ok:
                st.session_state.token = r.json()["token"]
                st.rerun()
            else:
                st.error("Invalid credentials")
    else:
        st.success("Logged in")
        if st.button("Log out"):
            st.session_state.token = None
            st.rerun()

    st.divider()
    st.subheader("Run pipeline")
    zap_f = st.file_uploader("ZAP report (json)", type=["json"])
    nuclei_f = st.file_uploader("Nuclei report (jsonl)", type=["jsonl", "json"])
    nmap_f = st.file_uploader("Nmap report (xml)", type=["xml"])
    if st.button("Ingest & score", disabled=not st.session_state.token):
        files = {}
        if zap_f: files["zap_file"] = (zap_f.name, zap_f.getvalue())
        if nuclei_f: files["nuclei_file"] = (nuclei_f.name, nuclei_f.getvalue())
        if nmap_f: files["nmap_file"] = (nmap_f.name, nmap_f.getvalue())
        headers = {"Authorization": f"Bearer {st.session_state.token}"}
        with st.spinner("Running pipeline..."):
            r = requests.post(f"{API_BASE}/scans/upload", files=files, headers=headers)
        if r.ok:
            st.success(f"Pipeline complete: {r.json()}")
        else:
            st.error(r.text)

if not st.session_state.token:
    st.info("Log in from the sidebar to view findings (default demo creds: admin1 / changeme).")
    st.stop()

headers = {"Authorization": f"Bearer {st.session_state.token}"}

# ---------- before/after metric ----------
m = requests.get(f"{API_BASE}/metrics/noise-reduction", headers=headers)
if m.ok:
    metric = m.json()
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Raw findings", metric["raw_findings"])
    c2.metric("Final ranked findings", metric["final_findings"])
    c3.metric("Collapsed as duplicates", metric["findings_collapsed"])
    c4.metric("Noise reduction", f"{metric['noise_reduction_pct']}%")
else:
    st.warning("No pipeline run yet — upload scanner outputs in the sidebar and click 'Ingest & score'.")
    st.stop()

# ---------- findings table ----------
band_filter = st.selectbox("Filter by risk band", ["All", "Critical", "High", "Medium", "Low"])
params = {} if band_filter == "All" else {"band": band_filter}
resp = requests.get(f"{API_BASE}/findings", headers=headers, params=params)
findings = resp.json()["findings"]
df = pd.DataFrame(findings)

if not df.empty:
    band_colors = {"Critical": "#B00020", "High": "#E85D04", "Medium": "#FFC300", "Low": "#4CAF50"}
    fig = px.bar(
        df.sort_values("risk_score"), x="risk_score", y="title", color="risk_band",
        color_discrete_map=band_colors, orientation="h", height=max(300, 30 * len(df)),
        labels={"risk_score": "Risk score (0-100)", "title": "Finding"},
    )
    st.plotly_chart(fig, use_container_width=True)

    st.subheader("Ranked, ticket-ready findings")
    show_cols = ["risk_score", "risk_band", "asset", "port", "title", "cve_id",
                 "kev_listed", "cvss_score", "epss_score", "dedup_type", "contributing_scanners"]
    st.dataframe(
        df[show_cols].rename(columns={
            "asset": "where (asset)", "port": "port",
            "contributing_scanners": "how it was found (scanner(s))",
        }),
        use_container_width=True, hide_index=True,
    )

    st.subheader("Finding details")
    st.caption("Where it is, how it was detected, and the evidence behind the score — "
               "everything a ticket assignee needs without opening the raw scanner output.")
    selected_title = st.selectbox("Pick a finding", df["title"])
    detail = next(f for f in findings if f["title"] == selected_title)

    band_colors = {"Critical": "#B00020", "High": "#E85D04", "Medium": "#FFC300", "Low": "#4CAF50"}
    st.markdown(
        f"### {detail['title']} &nbsp; "
        f"<span style='background:{band_colors.get(detail['risk_band'], '#999')};"
        f"color:white;padding:2px 10px;border-radius:6px;font-size:0.8em'>"
        f"{detail['risk_band']} · {detail['risk_score']}</span>",
        unsafe_allow_html=True,
    )

    loc_col, scan_col, threat_col = st.columns(3)
    with loc_col:
        st.markdown("**📍 Where**")
        st.write(f"Asset: `{detail['asset']}`")
        st.write(f"Port: `{detail['port'] or 'n/a'}`")
        st.write(f"CVE: `{detail.get('cve_id') or 'none mapped'}`")
    with scan_col:
        st.markdown("**🔍 How it was found**")
        scanners = detail.get("contributing_scanners") or [detail.get("source_scanner")]
        st.write(f"Scanner(s): `{', '.join(sorted(set(scanners)))}`")
        st.write(f"Dedup: `{detail.get('dedup_type', 'unique')}`")
        st.write(f"Scanned: `{detail.get('scan_timestamp', 'n/a')}`")
    with threat_col:
        st.markdown("**⚠️ Threat intel**")
        st.write(f"CVSS: `{detail.get('cvss_score') if detail.get('cvss_score') is not None else 'n/a'}`")
        st.write(f"EPSS: `{detail.get('epss_score') if detail.get('epss_score') is not None else 'n/a'}`")
        st.write(f"KEV listed: `{'YES — actively exploited' if detail.get('kev_listed') else 'no'}`")

    st.markdown("**Description**")
    st.write(detail.get("description") or "_no description provided by scanner_")

    st.markdown("**Evidence**")
    st.code(detail.get("evidence") or "no evidence captured", language=None)

    st.markdown("**Why did this score what it scored?**")
    breakdown = dict(detail["score_breakdown"])
    floor = breakdown.get("cvss_severity_floor_applied")
    if floor:
        st.warning(
            f"Band floored to **{floor}** because CVSS {detail.get('cvss_score')} is in the "
            f"{floor} severity range, even though the blended risk score alone would land lower."
        )
    st.json(breakdown)
    with st.expander("Full finding record (raw)"):
        st.json(detail)
else:
    st.info("No findings match this filter.")
