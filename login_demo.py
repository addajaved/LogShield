
import streamlit as st
import pandas as pd
from datetime import datetime
from pathlib import Path
import json

st.set_page_config(
    page_title="LogShield Login Portal",
    page_icon="🔐",
    layout="centered"
)

LOG_FILE = Path("login_activity.jsonl")

# Demo accounts for university testing
USERS = {
    "admin": "admin123",
    "student": "student123"
}

def save_activity(username, status, ip="127.0.0.1"):
    record = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "username": username,
        "status": status,
        "ip_address": ip
    }

    with LOG_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record) + "\n")

st.markdown(
    "<h1 style='text-align:center'>🔐 LogShield</h1>",
    unsafe_allow_html=True
)
st.markdown(
    "<p style='text-align:center;color:gray'>Secure Login Testing Portal</p>",
    unsafe_allow_html=True
)

if "logged_in" not in st.session_state:
    st.session_state.logged_in = False

if "username" not in st.session_state:
    st.session_state.username = ""

if st.session_state.logged_in:
    st.success(f"Login successful! Welcome, {st.session_state.username}")

    st.write("You are now logged in to the LogShield demo portal.")

    if st.button("Logout", use_container_width=True):
        save_activity(st.session_state.username, "LOGOUT")
        st.session_state.logged_in = False
        st.session_state.username = ""
        st.rerun()

else:
    st.subheader("Login to your account")

    username = st.text_input("Username")
    password = st.text_input("Password", type="password")

    if st.button("Login", use_container_width=True):
        if username in USERS and USERS[username] == password:
            save_activity(username, "SUCCESS")
            st.session_state.logged_in = True
            st.session_state.username = username
            st.rerun()
        else:
            save_activity(username if username else "Unknown", "FAILED")
            st.error("Invalid username or password!")

    st.divider()
    st.caption("Demo accounts for university testing:")
    st.code("Username: admin    Password: admin123")
    st.code("Username: student  Password: student123")
