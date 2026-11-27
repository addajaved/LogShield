import re
from io import BytesIO
from datetime import datetime, timedelta

import pandas as pd
import plotly.express as px
import streamlit as st
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

st.set_page_config(page_title="LogShield", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.stApp {background: #0b1220; color: #e5e7eb;}
[data-testid="stMetric"] {background: #111c2e; padding: 14px; border-radius: 12px;}
div[data-testid="stAlert"] {border-radius: 10px;}
</style>
""", unsafe_allow_html=True)

st.title("🛡️ LogShield")
st.caption("Intelligent Login Threat Detector | Log analysis and failed-login monitoring")

SAMPLE = """10:00:01 admin 192.168.1.10 FAILED
10:00:05 admin 192.168.1.10 FAILED
10:00:09 admin 192.168.1.10 FAILED
10:00:12 admin 192.168.1.10 FAILED
10:00:15 admin 192.168.1.10 FAILED
10:01:00 student 192.168.1.20 SUCCESS
10:02:00 user1 192.168.1.30 SUCCESS
10:03:00 user2 192.168.1.40 FAILED
"""

def parse_text(content):
    rows = []
    # Expected format: HH:MM:SS username IP STATUS
    pattern = re.compile(
        r"^\s*(\d{2}:\d{2}:\d{2})\s+(\S+)\s+"
        r"(\d{1,3}(?:\.\d{1,3}){3})\s+(FAILED|SUCCESS)\s*$",
        re.IGNORECASE
    )
    for line_number, line in enumerate(content.splitlines(), start=1):
        if not line.strip():
            continue
        match = pattern.match(line)
        if match:
            time_text, username, ip, status = match.groups()
            rows.append({
                "timestamp": pd.to_datetime(time_text, format="%H:%M:%S", errors="coerce"),
                "username": username,
                "ip_address": ip,
                "status": status.upper()
            })
    return pd.DataFrame(rows)

def parse_upload(uploaded_file):
    name = uploaded_file.name.lower()
    if name.endswith(".csv"):
        df = pd.read_csv(uploaded_file)
        # CSV column names should be: timestamp, username, ip_address, status
        df.columns = [str(c).strip().lower() for c in df.columns]
        required = {"timestamp", "username", "ip_address", "status"}
        if not required.issubset(df.columns):
            raise ValueError("CSV needs columns: timestamp, username, ip_address, status")
        df = df[["timestamp", "username", "ip_address", "status"]].copy()
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
        df["status"] = df["status"].astype(str).str.upper().str.strip()
        return df
    content = uploaded_file.getvalue().decode("utf-8", errors="replace")
    return parse_text(content)

def classify_attempts(df):
    failed = df[df["status"] == "FAILED"].copy()
    if failed.empty:
        return pd.DataFrame(columns=["ip_address", "username", "failed_attempts", "duration_seconds", "risk_level"])

    findings = []
    # Evaluate each IP + username pair in a rolling five-minute window.
    for (ip, username), group in failed.groupby(["ip_address", "username"]):
        group = group.sort_values("timestamp")
        times = list(group["timestamp"].dropna())
        max_count = 0
        max_duration = 0
        for i, start in enumerate(times):
            window = [t for t in times[i:] if t - start <= pd.Timedelta(minutes=5)]
            if len(window) > max_count:
                max_count = len(window)
                max_duration = int((window[-1] - window[0]).total_seconds()) if len(window) > 1 else 0
        if max_count >= 5:
            risk = "HIGH"
        elif max_count >= 3:
            risk = "MEDIUM"
        else:
            risk = "LOW"
        findings.append({
            "ip_address": ip,
            "username": username,
            "failed_attempts": max_count,
            "duration_seconds": max_duration,
            "risk_level": risk
        })
    return pd.DataFrame(findings)

with st.sidebar:
    st.header("Log file")
    uploaded = st.file_uploader("Upload .txt, .log or .csv", type=["txt", "log", "csv"])
    use_sample = st.checkbox("Use the guide's sample data", value=uploaded is None)
    st.divider()
    st.caption("Demo thresholds (configurable):")
    st.write("1–2 failures: Low")
    st.write("3–4 failures: Medium")
    st.write("5+ failures in 5 minutes: High")

try:
    if uploaded is not None:
        logs = parse_upload(uploaded)
    elif use_sample:
        logs = parse_text(SAMPLE)
    else:
        st.info("Upload a log file or select the sample data in the sidebar.")
        st.stop()
except Exception as exc:
    st.error(f"Could not read this file: {exc}")
    st.stop()

if logs.empty:
    st.warning("No valid log rows were found. Check the file format.")
    st.stop()

logs["username"] = logs["username"].astype(str)
logs["ip_address"] = logs["ip_address"].astype(str)
logs["status"] = logs["status"].astype(str).str.upper().str.strip()
logs = logs[logs["status"].isin(["SUCCESS", "FAILED"])].dropna(subset=["timestamp"])

total = len(logs)
success = int((logs["status"] == "SUCCESS").sum())
failed_count = int((logs["status"] == "FAILED").sum())
success_rate = success / total * 100 if total else 0
failure_rate = failed_count / total * 100 if total else 0

findings = classify_attempts(logs)
high_findings = findings[findings["risk_level"] == "HIGH"]
suspicious_ips = int(high_findings["ip_address"].nunique())
possible_attacks = len(high_findings)

st.subheader("Analysis summary")
m1, m2, m3, m4 = st.columns(4)
m1.metric("Total login attempts", total)
m2.metric("Successful logins", success)
m3.metric("Failed logins", failed_count)
m4.metric("Success rate", f"{success_rate:.1f}%")

m5, m6, m7 = st.columns(3)
m5.metric("Failure rate", f"{failure_rate:.1f}%")
m6.metric("Suspicious IP addresses", suspicious_ips)
m7.metric("Possible brute-force patterns", possible_attacks)

st.divider()
left, right = st.columns(2)
with left:
    st.subheader("Successful vs failed logins")
    counts = logs["status"].value_counts().rename_axis("status").reset_index(name="count")
    fig = px.pie(counts, names="status", values="count", hole=0.45,
                 color="status", color_discrete_map={"SUCCESS": "#22c55e", "FAILED": "#ef4444"})
    st.plotly_chart(fig, use_container_width=True)
with right:
    st.subheader("Login attempts by username")
    by_user = logs.groupby(["username", "status"]).size().reset_index(name="attempts")
    fig2 = px.bar(by_user, x="username", y="attempts", color="status", barmode="group")
    st.plotly_chart(fig2, use_container_width=True)

st.subheader("Security alerts")
if findings.empty:
    st.success("No failed login attempts were found.")
else:
    alerts = findings[findings["risk_level"].isin(["MEDIUM", "HIGH"])]
    if alerts.empty:
        st.info("No medium- or high-risk pattern detected.")
    for _, row in alerts.iterrows():
        if row["risk_level"] == "HIGH":
            st.error(
                f"WARNING: Possible brute-force activity | IP: {row['ip_address']} | "
                f"Username: {row['username']} | Failed attempts: {row['failed_attempts']} | "
                f"Duration: {row['duration_seconds']} seconds | Risk: HIGH"
            )
        else:
            st.warning(
                f"Repeated failures | IP: {row['ip_address']} | Username: {row['username']} | "
                f"Failed attempts: {row['failed_attempts']} | Risk: MEDIUM"
            )

st.subheader("Risk analysis")
if not findings.empty:
    st.dataframe(findings, use_container_width=True, hide_index=True)

st.subheader("Search and filter logs")
c1, c2, c3 = st.columns(3)
username_filter = c1.text_input("Username contains")
ip_filter = c2.text_input("IP address contains")
status_filter = c3.selectbox("Login status", ["All", "SUCCESS", "FAILED"])
filtered = logs.copy()
if username_filter:
    filtered = filtered[filtered["username"].str.contains(username_filter, case=False, na=False)]
if ip_filter:
    filtered = filtered[filtered["ip_address"].str.contains(ip_filter, case=False, na=False)]
if status_filter != "All":
    filtered = filtered[filtered["status"] == status_filter]
st.dataframe(filtered, use_container_width=True, hide_index=True)

def make_pdf():
    buffer = BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=A4)
    width, height = A4
    y = height - 55
    pdf.setFont("Helvetica-Bold", 18)
    pdf.drawString(50, y, "LogShield - Security Analysis Report")
    y -= 35
    pdf.setFont("Helvetica", 11)
    lines = [
        f"Total login attempts: {total}",
        f"Successful logins: {success}",
        f"Failed logins: {failed_count}",
        f"Success rate: {success_rate:.1f}%",
        f"Failure rate: {failure_rate:.1f}%",
        f"Suspicious IP addresses (high risk): {suspicious_ips}",
        f"Possible brute-force patterns: {possible_attacks}",
        "",
        "Risk findings:"
    ]
    for line in lines:
        pdf.drawString(50, y, line)
        y -= 18
    if findings.empty:
        pdf.drawString(50, y, "No failed login findings.")
        y -= 18
    else:
        for _, row in findings.iterrows():
            line = (f"{row['risk_level']} | {row['ip_address']} | {row['username']} | "
                    f"{row['failed_attempts']} failed attempts | {row['duration_seconds']} seconds")
            pdf.drawString(50, y, line[:105])
            y -= 18
            if y < 60:
                pdf.showPage()
                y = height - 55
                pdf.setFont("Helvetica", 10)
    pdf.setFont("Helvetica-Oblique", 9)
    pdf.drawString(50, 35, "A detected pattern is a warning for investigation, not proof of an attack.")
    pdf.save()
    buffer.seek(0)
    return buffer.getvalue()

st.divider()
st.download_button(
    "⬇️ Download PDF security report",
    data=make_pdf(),
    file_name="LogShield_Security_Report.pdf",
    mime="application/pdf"
)

with st.expander("Expected sample result from the project guide"):
    st.write("The sample contains 8 attempts: 2 successful and 6 failed.")
    st.write("The admin account at 192.168.1.10 has 5 failures in 14 seconds, so it is flagged HIGH risk.")
    st.code(SAMPLE)
