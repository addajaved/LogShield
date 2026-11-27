import io
import ipaddress
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

# ============================================================
# LOGSHIELD | Fresh SOC Dashboard
# Uses the same logshield.db file as NEXUS.
# ============================================================

st.set_page_config(
    page_title="LOGSHIELD | Security Operations Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "logshield.db"
REPORT_DIR = BASE_DIR / "reports"
REPORT_DIR.mkdir(exist_ok=True)

EVENT_COLUMNS = [
    "timestamp", "username", "source_ip", "event_type",
    "status", "risk_level", "details"
]

# ---------------------------- LIGHT THEME ----------------------------
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
:root { color-scheme: light; }
html, body, [class*="css"] { font-family: Inter, Arial, sans-serif !important; }
.stApp { background:#f3f6fb !important; color:#172b4d !important; }
[data-testid="stAppViewContainer"], [data-testid="stMain"] { background:#f3f6fb !important; }
[data-testid="stHeader"] { background:#ffffff !important; }
[data-testid="stSidebar"] { background:#ffffff !important; border-right:1px solid #d8e1ee !important; }
[data-testid="stSidebar"] * { color:#172b4d !important; }
h1,h2,h3,h4,h5,p,label,li,span,small,div { }
.stMarkdown, .stMarkdown p, .stMarkdown li, .stCaption, [data-testid="stCaptionContainer"] { color:#26364d; }
h1,h2,h3,h4 { color:#14243a !important; font-weight:800 !important; }
[data-testid="stMetric"] { background:#ffffff; border:1px solid #dce5f0; padding:14px 16px; border-radius:12px; box-shadow:0 2px 8px rgba(24,45,75,.04); }
[data-testid="stMetricLabel"] p { color:#53657d !important; font-weight:700 !important; }
[data-testid="stMetricValue"] { color:#075985 !important; }
.stTextInput input, .stTextArea textarea, .stNumberInput input {
 background:#ffffff !important; color:#172b4d !important; -webkit-text-fill-color:#172b4d !important;
 border:1px solid #bdcbdc !important; border-radius:8px !important;
}
.stTextInput input::placeholder, .stTextArea textarea::placeholder { color:#718096 !important; -webkit-text-fill-color:#718096 !important; }
[data-baseweb="select"] > div { background:#ffffff !important; color:#172b4d !important; border-color:#bdcbdc !important; }
[data-baseweb="select"] * { color:#172b4d !important; }
[data-baseweb="popover"], [data-baseweb="menu"], [role="listbox"], [role="option"] { background:#ffffff !important; color:#172b4d !important; }
.stButton button, .stFormSubmitButton button, .stDownloadButton button {
 background:#075985 !important; color:#ffffff !important; border:1px solid #075985 !important;
 border-radius:8px !important; font-weight:700 !important;
}
.stButton button p, .stFormSubmitButton button p, .stDownloadButton button p { color:#ffffff !important; }
.stButton button:hover, .stFormSubmitButton button:hover, .stDownloadButton button:hover { background:#0c789f !important; border-color:#0c789f !important; }
.stCheckbox label, .stRadio label { color:#26364d !important; }
[data-testid="stDataFrame"], [data-testid="stTable"] { background:#ffffff !important; border:1px solid #d7e1ed !important; border-radius:10px !important; }
[data-testid="stDataFrame"] * { color:#172b4d !important; }
[data-testid="stAlert"] { border-radius:10px !important; }
hr { border-color:#dce5f0 !important; }
.hero { background:linear-gradient(110deg,#ffffff,#eaf3fb); border:1px solid #cbdbea; border-left:5px solid #087eaa; border-radius:14px; padding:22px 25px; margin:2px 0 22px; }
.hero-title { color:#075985 !important; font-size:24px; font-weight:800; letter-spacing:.4px; }
.hero-sub { color:#53657d !important; margin-top:7px; font-size:14px; }
.metric-card { background:#ffffff; border:1px solid #d8e2ee; border-radius:12px; padding:16px; min-height:105px; box-shadow:0 2px 8px rgba(24,45,75,.04); }
.metric-label { color:#53657d !important; font-size:11px; font-weight:800; letter-spacing:.8px; }
.metric-value { color:#075985 !important; font-size:27px; font-weight:800; margin-top:8px; }
.metric-note { color:#718096 !important; font-size:12px; margin-top:3px; }
.brand { color:#075985 !important; font-size:23px; font-weight:800; letter-spacing:1px; }
div[data-testid="stVerticalBlock"] > div:has(> div.metric-card) { gap:0; }
</style>
""", unsafe_allow_html=True)


# ---------------------------- DATABASE ----------------------------
def connect():
    return sqlite3.connect(DB_PATH, timeout=30)


def init_db():
    with connect() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                username TEXT,
                source_ip TEXT,
                event_type TEXT NOT NULL,
                status TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                details TEXT
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS ip_watchlist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                reason TEXT,
                added_at TEXT NOT NULL
            )
        """)
        cols = {r[1] for r in con.execute("PRAGMA table_info(security_events)")}
        # Additive migration only: existing records are preserved.
        if "source" not in cols:
            con.execute("ALTER TABLE security_events ADD COLUMN source TEXT NOT NULL DEFAULT 'NEXUS/LEGACY'")
        con.commit()


init_db()


def load_events():
    with connect() as con:
        df = pd.read_sql_query(
            "SELECT * FROM security_events ORDER BY id DESC", con
        )
    for col in EVENT_COLUMNS:
        if col not in df.columns:
            df[col] = ""
    if "source" not in df.columns:
        df["source"] = "NEXUS/LEGACY"
    if df.empty:
        df["timestamp_dt"] = pd.to_datetime(pd.Series(dtype=str), errors="coerce")
        return df
    for col in EVENT_COLUMNS + ["source"]:
        df[col] = df[col].fillna("").astype(str).str.strip()
    df["status"] = df["status"].str.upper()
    df["risk_level"] = df["risk_level"].str.upper()
    df["source"] = df["source"].replace("", "NEXUS/LEGACY")
    # Old simulator rows are explicitly separated from authentication logs.
    sim_mask = df["event_type"].str.upper().str.contains("SIMULATION", na=False)
    df.loc[sim_mask, "source"] = "SIMULATION"
    df["timestamp_dt"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df


def insert_event(row, source="NEXUS/LEGACY"):
    with connect() as con:
        con.execute("""
            INSERT INTO security_events
            (timestamp, username, source_ip, event_type, status, risk_level, details, source)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            str(row.get("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))),
            str(row.get("username", "")), str(row.get("source_ip", "")),
            str(row.get("event_type", "LOGIN")), str(row.get("status", "FAILED")).upper(),
            str(row.get("risk_level", "MEDIUM")).upper(), str(row.get("details", "")),
            source
        ))
        con.commit()


def watchlist_data():
    with connect() as con:
        return pd.read_sql_query("SELECT * FROM ip_watchlist ORDER BY added_at DESC", con)


# ---------------------------- DATA / DETECTION ----------------------------
ALIASES = {
    "timestamp": ["timestamp", "time", "date", "datetime", "event_time", "created_at", "login_time"],
    "username": ["username", "user", "account", "user_name", "login", "email"],
    "source_ip": ["source_ip", "ip", "ip_address", "src_ip", "client_ip", "remote_ip"],
    "event_type": ["event_type", "event", "action", "type", "activity"],
    "status": ["status", "result", "outcome", "login_status", "authentication_status"],
    "risk_level": ["risk_level", "risk", "severity", "level"],
    "details": ["details", "description", "message", "reason", "info"],
}


def norm_header(x):
    return str(x).strip().lower().replace(" ", "_").replace("-", "_")


def auto_mapping(columns):
    normalized = {norm_header(c): c for c in columns}
    return {target: next((normalized[a] for a in aliases if a in normalized), None)
            for target, aliases in ALIASES.items()}


def norm_status(value):
    value = str(value).strip().upper()
    if value in {"SUCCESS", "SUCCEEDED", "OK", "PASS", "PASSED", "LOGIN_SUCCESS", "ACCEPTED"}:
        return "SUCCESS"
    if value in {"FAILED", "FAIL", "FAILURE", "DENIED", "ERROR", "LOGIN_FAILED", "REJECTED"}:
        return "FAILED"
    return value


def norm_risk(value, status):
    value = str(value).strip().upper()
    return value if value in {"LOW", "MEDIUM", "HIGH", "CRITICAL"} else ("LOW" if status == "SUCCESS" else "MEDIUM")


def prepare_csv(raw, mapping):
    """Normalize a CSV while preserving missing IPs as unknown, never inventing them."""
    out = pd.DataFrame(index=raw.index)
    for target in EVENT_COLUMNS:
        source_col = mapping.get(target)
        if source_col and source_col in raw.columns:
            out[target] = raw[source_col]
        else:
            out[target] = ""

    out["timestamp_dt"] = pd.to_datetime(out["timestamp"], errors="coerce")
    out["timestamp"] = out["timestamp_dt"].dt.strftime("%Y-%m-%d %H:%M:%S")

    for col in ["username", "source_ip", "event_type", "details"]:
        out[col] = out[col].fillna("").astype(str).str.strip()

    out["status"] = out["status"].apply(norm_status)
    out["risk_level"] = [norm_risk(r, s) for r, s in zip(out["risk_level"], out["status"])]
    out.loc[out["event_type"].eq(""), "event_type"] = "LOGIN"
    out.loc[out["details"].eq(""), "details"] = "Imported from CSV"

    valid_status = out["status"].isin(["SUCCESS", "FAILED"])
    # A blank source_ip is allowed for NEXUS logs that do not record client IP.
    # If an IP is present, it must still be a syntactically valid IPv4/IPv6 address.
    valid_ip = out["source_ip"].eq("") | out["source_ip"].apply(valid_ip_address)
    valid = out["timestamp_dt"].notna() & out["username"].ne("") & valid_ip & valid_status
    return out, valid


def valid_ip_address(value):
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def detect_threats(df):
    if df.empty:
        return []
    data = df.copy()
    data["ts"] = pd.to_datetime(data["timestamp"], errors="coerce")
    data["status"] = data["status"].astype(str).str.upper()
    data = data.dropna(subset=["ts"])
    failed = data[data["status"] == "FAILED"]
    found = []
    for ip, group in failed[failed["source_ip"].ne("")].groupby("source_ip"):
        group = group.sort_values("ts")
        times = group["ts"].tolist()
        max_count = 0
        max_user_count = 0
        for i, current in enumerate(times):
            window = group[(group["ts"] >= current - timedelta(minutes=15)) & (group["ts"] <= current)]
            if len(window) > max_count:
                max_count = len(window)
                max_user_count = window["username"].nunique()
        if max_count >= 5:
            found.append({
                "Threat": "Password Spraying" if max_user_count >= 3 else "Brute Force Attack",
                "Source IP": ip, "Attempts": max_count, "Severity": "CRITICAL",
                "Description": f"{max_user_count} account(s) targeted within 15 minutes."
            })
    for ip, group in data[data["source_ip"].ne("")].groupby("source_ip"):
        for _, success in group[group["status"] == "SUCCESS"].iterrows():
            prior = group[
                (group["ts"] >= success["ts"] - timedelta(minutes=15)) &
                (group["ts"] < success["ts"]) & (group["status"] == "FAILED")
            ]
            if len(prior) >= 3:
                found.append({
                    "Threat": "Suspicious Successful Login", "Source IP": ip,
                    "Attempts": len(prior), "Severity": "HIGH",
                    "Description": "A successful login followed repeated failures."
                })
                break
    # If a source IP was not recorded, still analyze repeated failures per username.
    # These findings are explicitly labelled as unknown-IP events.
    unknown_failed = failed[failed["source_ip"].fillna("").astype(str).str.strip().eq("")]
    for username, group in unknown_failed.groupby("username"):
        group = group.sort_values("ts")
        best_count = 0
        best_duration = 0
        times = group["ts"].tolist()
        for i, start in enumerate(times):
            window_times = [t for t in times[i:] if t - start <= timedelta(minutes=15)]
            if len(window_times) > best_count:
                best_count = len(window_times)
                best_duration = int((window_times[-1] - window_times[0]).total_seconds()) if len(window_times) > 1 else 0
        if best_count >= 5:
            severity = "CRITICAL"
            threat = "Possible Brute Force (IP Not Recorded)"
        elif best_count >= 3:
            severity = "MEDIUM"
            threat = "Repeated Failed Logins (IP Not Recorded)"
        else:
            continue
        found.append({
            "Threat": threat,
            "Source IP": "Unknown (not recorded)",
            "Attempts": best_count,
            "Severity": severity,
            "Description": f"{username}: {best_count} failed attempts in 15 minutes; NEXUS did not record a source IP."
        })

    # Keep one strongest detection for each threat/IP pair.
    unique = {}
    for item in found:
        key = (item["Threat"], item["Source IP"])
        if key not in unique or item["Attempts"] > unique[key]["Attempts"]:
            unique[key] = item
    return list(unique.values())


# ---------------------------- UI HELPERS ----------------------------
def hero(title, subtitle):
    st.markdown(
        f'<div class="hero"><div class="hero-title">🛡️ {title}</div>'
        f'<div class="hero-sub">{subtitle}</div></div>',
        unsafe_allow_html=True
    )


def metric(label, value, note=""):
    st.markdown(
        f'<div class="metric-card"><div class="metric-label">{label}</div>'
        f'<div class="metric-value">{value}</div><div class="metric-note">{note}</div></div>',
        unsafe_allow_html=True
    )


def table(df, height=420):
    if df is None or df.empty:
        st.info("No records to display.")
    else:
        st.dataframe(df, use_container_width=True, hide_index=True, height=height)


def chart_style(fig):
    fig.update_layout(
        template="plotly_white",
        paper_bgcolor="#ffffff",
        plot_bgcolor="#ffffff",
        font=dict(color="#26364d"),
        margin=dict(l=15, r=15, t=45, b=15),
        legend=dict(font=dict(color="#26364d")),
    )
    fig.update_xaxes(gridcolor="#e7edf4", zerolinecolor="#e7edf4")
    fig.update_yaxes(gridcolor="#e7edf4", zerolinecolor="#e7edf4")
    return fig


# ---------------------------- NAVIGATION / FILTER ----------------------------
with st.sidebar:
    st.markdown('<div style="text-align:center;padding:12px 4px;"><div style="font-size:38px;">🛡️</div><div class="brand">LOGSHIELD</div><div style="font-size:10px;color:#64748b;letter-spacing:1px;">SECURITY OPERATIONS CENTER</div></div>', unsafe_allow_html=True)
    st.divider()
    page = st.radio("NAVIGATION", [
        "Overview", "Threat Detection", "Security Alerts", "IP Watchlist",
        "Attack Timeline", "Login Simulator", "Security Events",
        "Log Analyzer", "Reports", "Settings", "About"
    ])
    st.divider()
    st.caption("LOGSHIELD v5.0 • Local event analysis")
    if st.button("↻ Refresh", use_container_width=True):
        st.rerun()

all_events = load_events()
available_sources = ["ALL"] + sorted(all_events["source"].dropna().astype(str).unique().tolist()) if not all_events.empty else ["ALL"]
with st.sidebar:
    selected_source = st.selectbox("DATA SOURCE", available_sources, index=0)
    st.caption("Choose ALL or inspect one source at a time.")

events = all_events.copy()
if selected_source != "ALL":
    events = events[events["source"] == selected_source].copy()

alerts = detect_threats(events)
total = len(events)
statuses = events["status"].astype(str).str.upper() if total else pd.Series(dtype=str)
risks = events["risk_level"].astype(str).str.upper() if total else pd.Series(dtype=str)
failed = int((statuses == "FAILED").sum()) if total else 0
success = int((statuses == "SUCCESS").sum()) if total else 0
critical = int((risks == "CRITICAL").sum()) if total else 0
source_label = selected_source if selected_source != "ALL" else "All sources"


# ---------------------------- OVERVIEW ----------------------------
if page == "Overview":
    hero("SECURITY OPERATIONS CENTER", "Accurate event overview • Source-aware analytics • Clear reporting")
    st.caption(f"Showing: {source_label} | Database: {DB_PATH.name}")
    st.markdown("### SYSTEM OVERVIEW")
    cols = st.columns(4)
    with cols[0]: metric("TOTAL EVENTS", f"{total:,}", "Events in selected source")
    with cols[1]: metric("FAILED LOGINS", f"{failed:,}", "Failed authentication events")
    with cols[2]: metric("DETECTED THREATS", f"{len(alerts):,}", "Rule-based detections")
    with cols[3]: metric("CRITICAL EVENTS", f"{critical:,}", "Events marked critical")

    left, right = st.columns(2)
    with left:
        st.markdown("### AUTHENTICATION ACTIVITY")
        if total:
            auth = pd.DataFrame({"Status": ["Successful", "Failed"], "Count": [success, failed]})
            fig = px.pie(auth, names="Status", values="Count", hole=.58,
                         color="Status", color_discrete_map={"Successful":"#16a36a","Failed":"#e05260"})
            st.plotly_chart(chart_style(fig), use_container_width=True)
        else:
            st.info("No events in this source yet.")
    with right:
        st.markdown("### RISK DISTRIBUTION")
        if total:
            risk_df = risks.value_counts().rename_axis("Risk Level").reset_index(name="Events")
            fig = px.bar(risk_df, x="Risk Level", y="Events", color="Risk Level",
                         color_discrete_map={"LOW":"#16a36a","MEDIUM":"#e0a126","HIGH":"#e07826","CRITICAL":"#d9485b"})
            st.plotly_chart(chart_style(fig), use_container_width=True)
        else:
            st.info("Risk chart appears when records are available.")

    st.markdown("### EVENTS BY SOURCE")
    if not all_events.empty:
        source_df = all_events.groupby("source").size().reset_index(name="Events").sort_values("Events", ascending=False)
        table(source_df, height=220)
    st.markdown("### RECENT EVENTS")
    display_cols = ["id"] + EVENT_COLUMNS + ["source"]
    display_cols = [c for c in display_cols if c in events.columns]
    table(events[display_cols].head(15), height=420)
    st.caption("LOGSHIELD analyzes saved authentication events; it does not independently capture live network traffic.")


# ---------------------------- THREAT DETECTION ----------------------------
elif page == "Threat Detection":
    hero("THREAT DETECTION ENGINE", "Rule-based analysis of login patterns in the selected data source")
    c1,c2,c3 = st.columns(3)
    with c1: metric("BRUTE FORCE RULE", "5+", "Failed attempts / IP / 15 minutes")
    with c2: metric("PASSWORD SPRAY RULE", "3+", "Distinct usernames targeted")
    with c3: metric("SUSPICIOUS LOGIN RULE", "3+", "Failures before a success")
    st.markdown("### DETECTION RESULTS")
    if alerts:
        table(pd.DataFrame(alerts), height=350)
        for item in alerts:
            st.warning(f'{item["Severity"]} • {item["Threat"]} • {item["Source IP"]} • {item["Attempts"]} attempts')
    else:
        st.success("No threats detected in the selected source.")
    st.caption(f"Analysis scope: {source_label} ({total} events)")


# ---------------------------- SECURITY ALERTS ----------------------------
elif page == "Security Alerts":
    hero("SECURITY ALERT CENTER", "Review detected threats and stored event risk levels")
    if alerts:
        alert_df = pd.DataFrame(alerts)
        table(alert_df)
        st.download_button("Download alerts CSV", alert_df.to_csv(index=False).encode("utf-8-sig"), "logshield_alerts.csv", "text/csv")
    else:
        st.success("No active rule-based detections in the selected source.")
    if total:
        st.markdown("### STORED RISK SUMMARY")
        summary = risks.value_counts().rename_axis("Risk Level").reset_index(name="Events")
        table(summary, height=240)


# ---------------------------- IP WATCHLIST ----------------------------
elif page == "IP Watchlist":
    hero("IP WATCHLIST", "Manage IP addresses that need additional attention")
    with st.form("add_watch"):
        ip_text = st.text_input("IP address", placeholder="192.0.2.25")
        reason = st.text_input("Reason", placeholder="Repeated failed login attempts")
        submitted = st.form_submit_button("Add IP")
    if submitted:
        try:
            clean_ip = str(ipaddress.ip_address(ip_text.strip()))
            with connect() as con:
                con.execute("INSERT INTO ip_watchlist (ip_address,reason,added_at) VALUES (?,?,?)",
                            (clean_ip, reason.strip(), datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
                con.commit()
            st.success("IP added to watchlist.")
            st.rerun()
        except ValueError:
            st.error("Enter a valid IPv4 or IPv6 address.")
        except sqlite3.IntegrityError:
            st.warning("That IP is already on the watchlist.")
    watch = watchlist_data()
    st.markdown("### WATCHLIST RECORDS")
    table(watch)
    if not watch.empty:
        selected_ip = st.selectbox("Select IP to remove", watch["ip_address"].tolist())
        if st.button("Remove selected IP"):
            with connect() as con:
                con.execute("DELETE FROM ip_watchlist WHERE ip_address=?", (selected_ip,))
                con.commit()
            st.success("IP removed.")
            st.rerun()


# ---------------------------- ATTACK TIMELINE ----------------------------
elif page == "Attack Timeline":
    hero("ATTACK TIMELINE", "Chronological view of authentication events")
    if total:
        timeline = events.dropna(subset=["timestamp_dt"]).sort_values("timestamp_dt")
        if not timeline.empty:
            fig = px.scatter(timeline, x="timestamp_dt", y="source_ip", color="risk_level",
                             symbol="status", hover_data=["username","event_type","details","source"],
                             labels={"timestamp_dt":"Event time","source_ip":"Source IP"})
            st.plotly_chart(chart_style(fig), use_container_width=True)
            table(timeline[["id"]+EVENT_COLUMNS+["source"]].tail(500), height=500)
        else:
            st.warning("No valid timestamps available.")
    else:
        st.info("No events available in the selected source.")


# ---------------------------- LOGIN SIMULATOR ----------------------------
elif page == "Login Simulator":
    hero("LOGIN SIMULATOR", "Generate clearly labelled demonstration records")
    st.warning("Simulation data is test data. It is stored separately as SIMULATION source.")
    with st.form("simulator"):
        sim_user = st.text_input("Username", "demo_user")
        sim_ip = st.text_input("Source IP", "192.0.2.10")
        sim_status = st.selectbox("Result", ["FAILED","SUCCESS"])
        sim_count = st.slider("Number of events", 1, 10, 5)
        go = st.form_submit_button("Generate simulation events")
    if go:
        try:
            clean_ip = str(ipaddress.ip_address(sim_ip.strip()))
            for _ in range(sim_count):
                insert_event({
                    "timestamp":datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "username":sim_user.strip() or "demo_user", "source_ip":clean_ip,
                    "event_type":"SIMULATION", "status":sim_status,
                    "risk_level":"HIGH" if sim_status=="FAILED" else "LOW",
                    "details":"SIMULATION EVENT - Generated by LOGSHIELD"
                }, "SIMULATION")
            st.success(f"{sim_count} simulation event(s) saved.")
            st.rerun()
        except ValueError:
            st.error("Enter a valid IP address.")
    st.markdown("### BRUTE-FORCE DEMO")
    if st.button("Generate 6 failed demo events"):
        for _ in range(6):
            insert_event({
                "timestamp":datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "username":"demo_admin","source_ip":"192.0.2.77","event_type":"SIMULATION",
                "status":"FAILED","risk_level":"HIGH",
                "details":"SIMULATION EVENT - Brute force demonstration"
            }, "SIMULATION")
        st.success("Six demo events created.")
        st.rerun()


# ---------------------------- SECURITY EVENTS ----------------------------
elif page == "Security Events":
    hero("SECURITY EVENT DATABASE", "Search, filter and export saved records")
    if total:
        a,b,c,d = st.columns(4)
        with a: status_filter = st.selectbox("Status", ["ALL","SUCCESS","FAILED"])
        with b: risk_filter = st.selectbox("Risk", ["ALL","LOW","MEDIUM","HIGH","CRITICAL"])
        with c: event_source_filter = st.selectbox("Source", ["ALL"]+sorted(events["source"].unique().tolist()))
        with d: search = st.text_input("Search user / IP / details")
        filtered = events.copy()
        if status_filter != "ALL": filtered = filtered[filtered["status"] == status_filter]
        if risk_filter != "ALL": filtered = filtered[filtered["risk_level"] == risk_filter]
        if event_source_filter != "ALL": filtered = filtered[filtered["source"] == event_source_filter]
        if search.strip():
            term = search.strip()
            mask = filtered[["username","source_ip","details","event_type"]].astype(str).apply(
                lambda col: col.str.contains(term, case=False, na=False)
            ).any(axis=1)
            filtered = filtered[mask]
        st.write(f"Matching records: **{len(filtered):,}**")
        export = filtered.drop(columns=["timestamp_dt"], errors="ignore")
        table(export, height=550)
        st.download_button("Export filtered events CSV", export.to_csv(index=False).encode("utf-8-sig"),
                           "logshield_filtered_events.csv", "text/csv")
    else:
        st.info("No events in the selected source.")


# ---------------------------- LOG ANALYZER ----------------------------
elif page == "Log Analyzer":
    hero("CSV LOG ANALYZER", "Upload original logs directly; blank source IP fields are accepted and clearly marked unknown")
    uploaded = st.file_uploader("Choose a CSV file", type=["csv"], key="log_csv")
    if uploaded:
        try:
            raw = pd.read_csv(uploaded, dtype=str, keep_default_na=False, encoding_errors="replace")
            if raw.empty:
                st.error("The CSV has no data rows.")
            else:
                st.success(f"Loaded {len(raw):,} rows and {len(raw.columns)} columns.")
                st.markdown("### ORIGINAL CSV PREVIEW")
                table(raw.head(15), height=350)
                st.markdown("### COLUMN MAPPING")
                suggestions = auto_mapping(raw.columns.tolist())
                normalized_headers = {norm_header(c) for c in raw.columns}
                nexus_headers = {"timestamp", "username", "source_ip", "event_type", "status", "risk_level", "details", "source"}
                is_nexus_csv = nexus_headers.issubset(normalized_headers)
                if is_nexus_csv:
                    mapping = suggestions
                    st.success("NEXUS log format detected. LOGSHIELD has mapped the columns automatically.")
                else:
                    st.markdown("### COLUMN MAPPING")
                    mapping = {}
                    mapping_cols = st.columns(2)
                    for i, target in enumerate(EVENT_COLUMNS):
                        with mapping_cols[i % 2]:
                            opts = ["-- Not mapped --"] + raw.columns.tolist()
                            suggestion = suggestions.get(target)
                            default = opts.index(suggestion) if suggestion in opts else 0
                            chosen = st.selectbox(target.replace("_"," ").title(), opts, index=default, key=f"freshmap_{target}")
                            mapping[target] = None if chosen == "-- Not mapped --" else chosen
                # IP is optional: NEXUS currently writes a blank source_ip field.
                # The importer must not reject otherwise valid login events for that reason.
                required = ["timestamp", "username", "status"]
                missing = [x for x in required if not mapping.get(x)]
                if missing:
                    st.warning("Map required columns: " + ", ".join(missing))
                else:
                    prepared, valid_mask = prepare_csv(raw, mapping)
                    valid_rows = prepared[valid_mask].copy()
                    invalid_rows = prepared[~valid_mask].copy()
                    unknown_ip_count = int(valid_rows["source_ip"].eq("").sum())
                    st.markdown("### VALIDATED DATA PREVIEW")
                    table(valid_rows[EVENT_COLUMNS].head(15), height=350)
                    x, y, z = st.columns(3)
                    with x: metric("TOTAL ROWS", len(prepared), "Rows read")
                    with y: metric("VALID ROWS", len(valid_rows), "Ready to import")
                    with z: metric("INVALID ROWS", len(invalid_rows), "Skipped on import")
                    if unknown_ip_count:
                        st.info(f"{unknown_ip_count} valid row(s) have a blank Source IP. They will be imported with IP marked as unknown; no IP address will be fabricated.")
                    if not invalid_rows.empty:
                        with st.expander("Show invalid rows"):
                            table(invalid_rows[EVENT_COLUMNS].head(100), height=350)
                    if len(valid_rows):
                        if is_nexus_csv:
                            import_clicked = st.button("Import NEXUS logs and analyze", type="primary")
                        else:
                            confirm = st.checkbox("I reviewed the preview and confirm import.")
                            import_clicked = st.button("Import valid rows", disabled=not confirm)
                        if import_clicked:
                            payload = valid_rows[EVENT_COLUMNS].copy()
                            source_col = next((c for c in raw.columns if norm_header(c) in {"source", "log_source", "application"}), None)
                            if source_col:
                                source_values = raw.loc[valid_rows.index, source_col].fillna("").astype(str).str.strip()
                                payload["source"] = source_values.replace("", "CSV").values
                            else:
                                payload["source"] = "CSV"
                            with connect() as con:
                                payload.to_sql("security_events", con, if_exists="append", index=False)
                            st.success(f"Imported {len(payload):,} event(s). Source labels from the CSV were preserved when available.")
                            st.rerun()
                    else:
                        st.error("No valid rows found. Check timestamp, username, and status values. A blank Source IP is allowed.")
        except Exception as exc:
            st.error(f"Could not read this CSV: {exc}")
    st.markdown("### DOWNLOAD SAMPLE CSV")
    sample = pd.DataFrame([{
        "timestamp":"2026-11-28 09:00:00","username":"student01","source_ip":"192.0.2.10",
        "event_type":"LOGIN","status":"SUCCESS","risk_level":"LOW","details":"Normal login"
    }])
    table(sample, height=120)
    st.download_button("Download CSV template", sample.to_csv(index=False).encode("utf-8-sig"),
                       "logshield_template.csv", "text/csv")


# ---------------------------- REPORTS ----------------------------
elif page == "Reports":
    hero("SECURITY REPORT CENTER", "Export records and generate a PDF summary")
    st.caption(f"Report scope: {source_label}")
    if not total:
        st.info("No events available in this source.")
    else:
        report = events.drop(columns=["timestamp_dt"], errors="ignore")
        a,b,c = st.columns(3)
        with a: metric("TOTAL EVENTS", total)
        with b: metric("FAILED LOGINS", failed)
        with c: metric("DETECTED THREATS", len(alerts))
        st.download_button("Download events CSV", report.to_csv(index=False).encode("utf-8-sig"),
                           "logshield_events_report.csv", "text/csv")
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4, landscape
            from reportlab.lib.styles import getSampleStyleSheet
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table as PDFTable, TableStyle
            buf = io.BytesIO()
            doc = SimpleDocTemplate(buf, pagesize=landscape(A4), rightMargin=25,leftMargin=25,topMargin=25,bottomMargin=25)
            styles = getSampleStyleSheet()
            story = [
                Paragraph("LOGSHIELD SECURITY REPORT", styles["Title"]),
                Spacer(1,10),
                Paragraph(f"Generated: {datetime.now():%Y-%m-%d %H:%M:%S}", styles["Normal"]),
                Paragraph(f"Source: {source_label} | Total: {total} | Success: {success} | Failed: {failed} | Threats: {len(alerts)}", styles["Normal"]),
                Spacer(1,12)
            ]
            rows = [["Timestamp","Username","Source IP","Event","Status","Risk","Source"]]
            for _, row in report.head(150).iterrows():
                rows.append([str(row.get("timestamp",""))[:19],str(row.get("username",""))[:18],
                             str(row.get("source_ip",""))[:18],str(row.get("event_type",""))[:14],
                             str(row.get("status",""))[:10],str(row.get("risk_level",""))[:10],
                             str(row.get("source",""))[:14]])
            pdf_table = PDFTable(rows, repeatRows=1)
            pdf_table.setStyle(TableStyle([
                ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#075985")),
                ("TEXTCOLOR",(0,0),(-1,0),colors.white),
                ("TEXTCOLOR",(0,1),(-1,-1),colors.HexColor("#172b4d")),
                ("GRID",(0,0),(-1,-1),.35,colors.HexColor("#bdcbdc")),
                ("FONTSIZE",(0,0),(-1,-1),7),("PADDING",(0,0),(-1,-1),4)
            ]))
            story.append(pdf_table)
            doc.build(story)
            st.download_button("Download PDF report", buf.getvalue(), "logshield_report.pdf", "application/pdf")
        except ImportError:
            st.error("ReportLab is missing. Install it inside your .venv: pip install reportlab")


# ---------------------------- SETTINGS ----------------------------
elif page == "Settings":
    hero("SYSTEM SETTINGS", "Database status, source overview and safe data controls")
    st.markdown("### DATABASE HEALTH")
    st.write(f"**Database path:** `{DB_PATH}`")
    st.write(f"**Database exists:** {'Yes' if DB_PATH.exists() else 'No'}")
    st.write(f"**Events in current filter:** {total}")
    st.write(f"**Events in database:** {len(all_events)}")
    st.write(f"**Watchlist entries:** {len(watchlist_data())}")
    st.success("SQLite database connection is available.")
    if not all_events.empty:
        st.markdown("### RECORD COUNTS BY SOURCE")
        table(all_events.groupby("source").size().reset_index(name="Events"), height=220)
    st.markdown("### CLEAR EVENT RECORDS")
    st.warning("This permanently deletes event records. It does not delete NEXUS users or IP watchlist entries.")
    clear_scope = st.selectbox("Records to clear", ["Selected source", "ALL sources"])
    confirm = st.checkbox("I understand this deletion cannot be undone.")
    if st.button("Delete event records", disabled=not confirm):
        with connect() as con:
            if clear_scope == "ALL sources":
                con.execute("DELETE FROM security_events")
            else:
                if selected_source == "ALL":
                    st.error("Choose one source in the sidebar, or select ALL sources above.")
                    st.stop()
                con.execute("DELETE FROM security_events WHERE source=?", (selected_source,))
            con.commit()
        st.success("Selected event records deleted.")
        st.rerun()


# ---------------------------- ABOUT ----------------------------
elif page == "About":
    hero("ABOUT LOGSHIELD", "Intelligent Login Threat Detection System")
    st.markdown("""
### PROJECT OVERVIEW
LOGSHIELD analyzes saved authentication events and identifies suspicious login patterns.

### FEATURES
- Brute-force and password-spraying detection
- Suspicious successful-login detection
- Source-aware dashboard and event filtering
- IP watchlist and attack timeline
- CSV upload with column mapping and validation
- CSV and PDF reports
- Shared SQLite database with NEXUS

### TECHNOLOGY
Python • Streamlit • SQLite • Pandas • Plotly • ReportLab

### IMPORTANT LIMITATION
LOGSHIELD analyzes events already stored in its local database or imported from files. It does not independently capture live network traffic.

**LOGSHIELD — Detect. Analyze. Protect.**
""")
