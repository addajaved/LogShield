
import streamlit as st
import sqlite3
import hashlib
import secrets
import hmac
import re
import pandas as pd

from pathlib import Path
from datetime import datetime, timedelta
from contextlib import contextmanager

# ============================================================
# NEXUS | CYBER LOGIN PORTAL
# Integrated with LOGSHIELD
# ============================================================

st.set_page_config(
    page_title="NEXUS | Cyber Login Portal",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="collapsed",
)

APP_DIR = Path(__file__).resolve().parent
DB_PATH = APP_DIR / "logshield.db"

PBKDF2_ITERATIONS = 310_000
MAX_FAILED_ATTEMPTS = 5
LOCK_MINUTES = 5

# ============================================================
# UI DESIGN
# ============================================================

st.markdown("""
<style>
:root {
    --primary: #2563eb;
    --dark: #172033;
    --muted: #64748b;
    --line: #dbe3ee;
}

.stApp {
    background: #f5f7fb;
    color: var(--dark);
}

[data-testid="stHeader"],
[data-testid="stAppViewContainer"] {
    background: #f5f7fb;
}

.block-container {
    max-width: 1180px;
    padding-top: 1.7rem;
    padding-bottom: 2.5rem;
}

.nx-brand {
    text-align: center;
    font-size: 46px;
    letter-spacing: 8px;
    font-weight: 900;
    color: #1d4ed8;
    margin: 5px 0 2px;
}

.nx-subtitle {
    text-align: center;
    color: #64748b;
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 2px;
    margin-bottom: 24px;
}

.nx-hero {
    background: linear-gradient(115deg, #eaf1ff, #f8fbff);
    border: 1px solid #d6e3ff;
    border-radius: 18px;
    padding: 22px 25px;
    margin-bottom: 18px;
}

.nx-hero h2 {
    color: #173b80;
}

.nx-hero p {
    color: #52627a;
}

.nx-kicker {
    color: #2563eb;
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 1.5px;
}

.nx-card {
    background: white;
    border: 1px solid #dbe3ee;
    border-radius: 16px;
    padding: 22px;
    box-shadow: 0 5px 18px rgba(15, 23, 42, .045);
}

div[data-baseweb="input"] > div,
div[data-baseweb="textarea"] > div {
    background: white !important;
    border: 1px solid #cbd5e1 !important;
    border-radius: 9px !important;
}

input, textarea {
    color: #172033 !important;
    -webkit-text-fill-color: #172033 !important;
}

input::placeholder {
    color: #94a3b8 !important;
}

.stButton > button,
.stFormSubmitButton > button {
    background: #2563eb !important;
    color: white !important;
    border: 1px solid #2563eb !important;
    border-radius: 9px !important;
    min-height: 42px;
    font-weight: 700 !important;
}

.stButton > button:hover,
.stFormSubmitButton > button:hover {
    background: #1d4ed8 !important;
}

.stTabs [data-baseweb="tab"] {
    color: #475569 !important;
    font-weight: 650;
}

.stTabs [aria-selected="true"] {
    color: #1d4ed8 !important;
}

[data-testid="stMetric"] {
    background: white;
    border: 1px solid #dbe3ee;
    border-radius: 13px;
    padding: 13px 15px;
}

.nx-footer {
    text-align: center;
    color: #94a3b8;
    font-size: 12px;
    padding-top: 10px;
}
</style>
""", unsafe_allow_html=True)


# ============================================================
# DATABASE CONNECTION
# ============================================================

@contextmanager
def db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row

    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def table_columns(conn, table_name):
    return {
        row["name"]
        for row in conn.execute(
            f"PRAGMA table_info({table_name})"
        )
    }


def now_text():
    return datetime.now().isoformat(timespec="seconds")


def initialize_database():

    with db_connection() as conn:

        # Users table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'Student',
                created_at TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1
            )
        """)

        # Shared security events table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                username TEXT,
                source_ip TEXT,
                event_type TEXT NOT NULL,
                status TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                details TEXT,
                source TEXT NOT NULL DEFAULT 'NEXUS'
            )
        """)

        # Login attempts table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                attempted_at TEXT NOT NULL,
                status TEXT NOT NULL
            )
        """)

        # Safe database migrations
        user_cols = table_columns(conn, "users")

        if "is_active" not in user_cols:
            conn.execute("""
                ALTER TABLE users
                ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1
            """)

        event_cols = table_columns(conn, "security_events")

        if "source" not in event_cols:
            conn.execute("""
                ALTER TABLE security_events
                ADD COLUMN source TEXT NOT NULL DEFAULT 'NEXUS'
            """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_attempts_user_time
            ON login_attempts(username, attempted_at)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_time
            ON security_events(timestamp)
        """)


# ============================================================
# PASSWORD SECURITY
# ============================================================

def password_hash(password):

    salt = secrets.token_bytes(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS
    )

    return (
        f"pbkdf2_sha256${PBKDF2_ITERATIONS}"
        f"${salt.hex()}${digest.hex()}"
    )


def check_password(password, stored_hash):

    try:
        algorithm, iterations, salt_hex, expected = (
            stored_hash.split("$")
        )

        if algorithm != "pbkdf2_sha256":
            return False

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iterations)
        ).hex()

        return hmac.compare_digest(actual, expected)

    except (ValueError, TypeError, AttributeError):
        return False


# ============================================================
# SECURITY EVENT LOGGING
# ============================================================

def log_event(username, event_type, status, risk, details):

    with db_connection() as conn:

        cols = table_columns(conn, "security_events")

        values = {
            "timestamp": now_text(),
            "username": username,
            "source_ip": "",
            "event_type": event_type,
            "status": status,
            "risk_level": risk,
            "details": "NEXUS: " + details,
            "source": "NEXUS"
        }

        insert_cols = [
            key for key in values
            if key in cols
        ]

        placeholders = ", ".join(
            "?" for _ in insert_cols
        )

        names = ", ".join(insert_cols)

        conn.execute(
            f"""
            INSERT INTO security_events ({names})
            VALUES ({placeholders})
            """,
            [values[key] for key in insert_cols]
        )


# ============================================================
# USER VALIDATION
# ============================================================

def validate_username(username):

    username = username.strip().lower()

    if not re.fullmatch(
        r"[a-z0-9_.-]{3,24}",
        username
    ):
        return None, (
            "Username 3–24 characters ka hona chahiye. "
            "Letters, numbers, dot, dash ya underscore use karein."
        )

    return username, None


# ============================================================
# ADMIN SETUP
# ============================================================

def admin_exists():

    with db_connection() as conn:

        result = conn.execute("""
            SELECT 1 FROM users
            WHERE role = 'Admin'
            LIMIT 1
        """).fetchone()

    return result is not None


def create_first_admin(username, password):

    username = username.strip().lower()

    with db_connection() as conn:

        existing = conn.execute("""
            SELECT 1 FROM users
            WHERE role = 'Admin'
            LIMIT 1
        """).fetchone()

        if existing:
            return False, "Admin account pehle se mojood hai."

        try:
            conn.execute("""
                INSERT INTO users
                (username, password_hash, role, created_at, is_active)
                VALUES (?, ?, 'Admin', ?, 1)
            """, (
                username,
                password_hash(password),
                now_text()
            ))

        except sqlite3.IntegrityError:
            return False, "Ye username pehle se mojood hai."

    log_event(
        username,
        "ADMIN_SETUP",
        "SUCCESS",
        "LOW",
        "Initial administrator account created"
    )

    return True, "Admin account create ho gaya. Ab login karein."


# ============================================================
# STUDENT REGISTRATION
# ============================================================

def register_user(username, password, confirm):

    clean_username, error = validate_username(username)

    if error:
        return False, error

    if len(password) < 8:
        return False, "Password kam az kam 8 characters ka hona chahiye."

    if password != confirm:
        return False, "Dono passwords match nahi karte."

    with db_connection() as conn:

        try:
            conn.execute("""
                INSERT INTO users
                (username, password_hash, role, created_at, is_active)
                VALUES (?, ?, 'Student', ?, 1)
            """, (
                clean_username,
                password_hash(password),
                now_text()
            ))

        except sqlite3.IntegrityError:
            return False, "Ye username pehle se mojood hai."

    log_event(
        clean_username,
        "REGISTER",
        "SUCCESS",
        "LOW",
        "New student account registered"
    )

    return True, "Account successfully create ho gaya. Ab login karein."


# ============================================================
# LOGIN SECURITY / ACCOUNT LOCK
# ============================================================

def lock_status(username):

    cutoff = (
        datetime.now() - timedelta(minutes=LOCK_MINUTES)
    ).isoformat(timespec="seconds")

    with db_connection() as conn:

        count = conn.execute("""
            SELECT COUNT(*)
            FROM login_attempts
            WHERE username = ?
            AND status = 'FAILED'
            AND attempted_at > ?
        """, (
            username,
            cutoff
        )).fetchone()[0]

    return count >= MAX_FAILED_ATTEMPTS, count


def authenticate(username, password):

    clean_username = username.strip().lower()

    locked, attempts = lock_status(clean_username)

    if locked:

        log_event(
            clean_username,
            "LOGIN_BLOCKED",
            "FAILED",
            "HIGH",
            "Login blocked after repeated failed attempts"
        )

        return (
            False,
            "Too many failed attempts. Account 5 minutes ke liye locked hai.",
            None
        )

    with db_connection() as conn:

        user = conn.execute("""
            SELECT id, username, password_hash, role, is_active
            FROM users
            WHERE username = ?
        """, (clean_username,)).fetchone()

    # Invalid username or password
    if user is None or not check_password(
        password,
        user["password_hash"]
    ):

        with db_connection() as conn:

            conn.execute("""
                INSERT INTO login_attempts
                (username, attempted_at, status)
                VALUES (?, ?, 'FAILED')
            """, (
                clean_username,
                now_text()
            ))

        log_event(
            clean_username,
            "LOGIN",
            "FAILED",
            "MEDIUM",
            "Invalid login credentials"
        )

        return False, "Username ya password incorrect hai.", None

    # Disabled account
    if not user["is_active"]:

        log_event(
            clean_username,
            "LOGIN",
            "FAILED",
            "HIGH",
            "Disabled account attempted login"
        )

        return (
            False,
            "Ye account administrator ne disable kiya hua hai.",
            None
        )

    # Successful login: clear previous failed attempts
    with db_connection() as conn:

        conn.execute("""
            DELETE FROM login_attempts
            WHERE username = ?
            AND status = 'FAILED'
        """, (clean_username,))

        conn.execute("""
            INSERT INTO login_attempts
            (username, attempted_at, status)
            VALUES (?, ?, 'SUCCESS')
        """, (
            clean_username,
            now_text()
        ))

    log_event(
        clean_username,
        "LOGIN",
        "SUCCESS",
        "LOW",
        "Successful login"
    )

    return True, "Login successful", user


# ============================================================
# CHANGE PASSWORD
# ============================================================

def change_password(
    username,
    old_password,
    new_password,
    confirm_password
):

    if len(new_password) < 8:
        return False, "New password kam az kam 8 characters ka hona chahiye."

    if new_password != confirm_password:
        return False, "New passwords match nahi karte."

    with db_connection() as conn:

        row = conn.execute("""
            SELECT password_hash
            FROM users
            WHERE username = ?
        """, (username,)).fetchone()

        if not row or not check_password(
            old_password,
            row["password_hash"]
        ):
            return False, "Current password incorrect hai."

        conn.execute("""
            UPDATE users
            SET password_hash = ?
            WHERE username = ?
        """, (
            password_hash(new_password),
            username
        ))

    log_event(
        username,
        "PASSWORD_CHANGE",
        "SUCCESS",
        "LOW",
        "Password changed"
    )

    return True, "Password successfully update ho gaya."


# ============================================================
# USER STATISTICS
# ============================================================

def load_user_stats(username):

    with db_connection() as conn:

        total = conn.execute("""
            SELECT COUNT(*)
            FROM security_events
            WHERE username = ?
        """, (username,)).fetchone()[0]

        successful = conn.execute("""
            SELECT COUNT(*)
            FROM security_events
            WHERE username = ?
            AND event_type = 'LOGIN'
            AND status = 'SUCCESS'
            AND source = 'NEXUS'
        """, (username,)).fetchone()[0]

        failed = conn.execute("""
            SELECT COUNT(*)
            FROM security_events
            WHERE username = ?
            AND event_type = 'LOGIN'
            AND status = 'FAILED'
            AND source = 'NEXUS'
        """, (username,)).fetchone()[0]

    return total, successful, failed


# ============================================================
# ADMIN DATA
# ============================================================

def admin_data():

    with db_connection() as conn:

        users = conn.execute("""
            SELECT id, username, role, created_at, is_active
            FROM users
            ORDER BY created_at DESC
        """).fetchall()

        events = conn.execute("""
            SELECT timestamp, username, event_type,
                   status, risk_level, details, source
            FROM security_events
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()

        counts = conn.execute("""
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN status = 'FAILED'
                    THEN 1 ELSE 0 END) AS failed,
                SUM(CASE WHEN status = 'SUCCESS'
                    THEN 1 ELSE 0 END) AS successful
            FROM security_events
            WHERE source = 'NEXUS'
        """).fetchone()

    return users, events, counts


def set_user_active(user_id, active):

    with db_connection() as conn:

        conn.execute("""
            UPDATE users
            SET is_active = ?
            WHERE id = ?
            AND role != 'Admin'
        """, (
            1 if active else 0,
            user_id
        ))


# ============================================================
# START APPLICATION
# ============================================================

initialize_database()

if "authenticated" not in st.session_state:
    st.session_state.authenticated = False

if "nx_username" not in st.session_state:
    st.session_state.nx_username = ""

if "nx_role" not in st.session_state:
    st.session_state.nx_role = ""


# ============================================================
# HEADER
# ============================================================

st.markdown(
    '<div class="nx-brand">NEXUS</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="nx-subtitle">'
    'CYBER LOGIN PORTAL &nbsp; • &nbsp; SECURE ACCESS SYSTEM'
    '</div>',
    unsafe_allow_html=True
)


# ============================================================
# FIRST ADMIN SETUP
# ============================================================

if not admin_exists():

    st.markdown("""
    <div class="nx-hero">
        <div class="nx-kicker">FIRST-TIME SETUP</div>
        <h2>Create your administrator account</h2>
        <p>For security, NEXUS does not use a public default admin password.</p>
    </div>
    """, unsafe_allow_html=True)

    with st.form("first_admin_form"):

        admin_name = st.text_input(
            "Admin username",
            placeholder="e.g. nexusadmin"
        )

        admin_pass = st.text_input(
            "Create admin password",
            type="password"
        )

        admin_confirm = st.text_input(
            "Confirm admin password",
            type="password"
        )

        setup_submit = st.form_submit_button(
            "CREATE ADMIN ACCOUNT",
            use_container_width=True
        )

    if setup_submit:

        clean, error = validate_username(admin_name)

        if error:
            st.error(error)

        elif len(admin_pass) < 12:
            st.error(
                "Admin password kam az kam 12 characters ka rakhein."
            )

        elif admin_pass != admin_confirm:
            st.error("Passwords match nahi karte.")

        else:

            ok, message = create_first_admin(
                clean,
                admin_pass
            )

            if ok:
                st.success(message)
                st.rerun()
            else:
                st.error(message)


# ============================================================
# LOGGED IN DASHBOARD
# ============================================================

elif st.session_state.authenticated:

    username = st.session_state.nx_username
    role = st.session_state.nx_role

    # Recheck account status on each app rerun
    with db_connection() as conn:
        current_user = conn.execute("""
            SELECT role, is_active
            FROM users
            WHERE username = ?
        """, (username,)).fetchone()

    if (
        current_user is None
        or not current_user["is_active"]
        or current_user["role"] != role
    ):

        st.session_state.authenticated = False
        st.session_state.nx_username = ""
        st.session_state.nx_role = ""

        st.error("Your account is no longer active. Please log in again.")
        st.rerun()

    st.markdown(f"""
    <div class="nx-hero">
        <div class="nx-kicker">AUTHENTICATED SESSION</div>
        <h2>Welcome back, {username}</h2>
        <p>Your NEXUS account is active. Security events are recorded for LOGSHIELD analysis.</p>
    </div>
    """, unsafe_allow_html=True)

    # --------------------------------------------------------
    # ADMIN DASHBOARD
    # --------------------------------------------------------

    if role == "Admin":

        users, events, counts = admin_data()

        m1, m2, m3, m4 = st.columns(4)

        m1.metric("Registered users", len(users))
        m2.metric("Total NEXUS events", counts["total"] or 0)
        m3.metric("Successful events", counts["successful"] or 0)
        m4.metric("Failed events", counts["failed"] or 0)

        dashboard_tab, users_tab, events_tab, password_tab = st.tabs([
            "📊 Admin Overview",
            "👥 User Management",
            "🛡️ Security Events",
            "🔑 Change Password"
        ])

        # Admin overview
        with dashboard_tab:

            st.subheader("System overview")

            st.caption(
                "Recent security activity recorded in the shared database."
            )

            if events:

                df = pd.DataFrame([
                    dict(row) for row in events
                ])

                st.dataframe(
                    df.head(15),
                    use_container_width=True,
                    hide_index=True
                )

            else:
                st.info("Abhi koi security event record nahi hua.")

        # User management
        with users_tab:

            st.subheader("Registered accounts")

            if users:

                user_df = pd.DataFrame([
                    dict(row) for row in users
                ])

                user_df["account_status"] = (
                    user_df["is_active"].map({
                        1: "Active",
                        0: "Disabled"
                    })
                )

                st.dataframe(
                    user_df[
                        [
                            "id",
                            "username",
                            "role",
                            "created_at",
                            "account_status"
                        ]
                    ],
                    use_container_width=True,
                    hide_index=True
                )

                st.divider()

                st.markdown("**Enable or disable a student account**")

                student_users = [
                    u for u in users
                    if u["role"] != "Admin"
                ]

                if student_users:

                    choices = {
                        f'{u["username"]} '
                        f'({"Active" if u["is_active"] else "Disabled"})': u
                        for u in student_users
                    }

                    selected_label = st.selectbox(
                        "Select student",
                        list(choices.keys())
                    )

                    selected_user = choices[selected_label]

                    if selected_user["is_active"]:

                        if st.button("DISABLE SELECTED ACCOUNT"):

                            set_user_active(
                                selected_user["id"],
                                False
                            )

                            log_event(
                                username,
                                "USER_DISABLED",
                                "SUCCESS",
                                "MEDIUM",
                                f'Administrator disabled account {selected_user["username"]}'
                            )

                            st.success("Account disabled.")
                            st.rerun()

                    else:

                        if st.button("ENABLE SELECTED ACCOUNT"):

                            set_user_active(
                                selected_user["id"],
                                True
                            )

                            log_event(
                                username,
                                "USER_ENABLED",
                                "SUCCESS",
                                "LOW",
                                f'Administrator enabled account {selected_user["username"]}'
                            )

                            st.success("Account enabled.")
                            st.rerun()

                else:
                    st.info("Abhi koi student account nahi hai.")

            else:
                st.info("No accounts found.")

        # Security events
        with events_tab:

            st.subheader("Latest security events")

            if events:

                event_df = pd.DataFrame([
                    dict(row) for row in events
                ])

                st.dataframe(
                    event_df,
                    use_container_width=True,
                    hide_index=True
                )

                csv_data = event_df.to_csv(
                    index=False
                ).encode("utf-8")

                st.download_button(
                    "⬇️ Download events CSV",
                    data=csv_data,
                    file_name="nexus_security_events.csv",
                    mime="text/csv"
                )

            else:
                st.info("No events recorded yet.")

        # Admin password
        with password_tab:

            st.subheader("Update administrator password")

            with st.form("admin_change_password"):

                old_pw = st.text_input(
                    "Current password",
                    type="password"
                )

                new_pw = st.text_input(
                    "New password",
                    type="password"
                )

                confirm_pw = st.text_input(
                    "Confirm new password",
                    type="password"
                )

                change_submit = st.form_submit_button(
                    "UPDATE PASSWORD",
                    use_container_width=True
                )

            if change_submit:

                ok, message = change_password(
                    username,
                    old_pw,
                    new_pw,
                    confirm_pw
                )

                if ok:
                    st.success(message)
                else:
                    st.error(message)

    # --------------------------------------------------------
    # STUDENT DASHBOARD
    # --------------------------------------------------------

    else:

        total, successful, failed = load_user_stats(username)

        m1, m2, m3 = st.columns(3)

        m1.metric("My security events", total)
        m2.metric("Successful logins", successful)
        m3.metric("Failed logins", failed)

        profile_tab, password_tab = st.tabs([
            "👤 My Account",
            "🔑 Change Password"
        ])

        with profile_tab:

            st.subheader("Account information")

            st.write("**Username:**", username)
            st.write("**Role:**", role)
            st.write("**Account status:** Active")

            st.success("Your account is authenticated.")

            st.info(
                "Your login activity is recorded by NEXUS "
                "for LOGSHIELD security analysis."
            )

        with password_tab:

            st.subheader("Change your password")

            with st.form("student_change_password"):

                old_pw = st.text_input(
                    "Current password",
                    type="password"
                )

                new_pw = st.text_input(
                    "New password",
                    type="password"
                )

                confirm_pw = st.text_input(
                    "Confirm new password",
                    type="password"
                )

                change_submit = st.form_submit_button(
                    "UPDATE PASSWORD",
                    use_container_width=True
                )

            if change_submit:

                ok, message = change_password(
                    username,
                    old_pw,
                    new_pw,
                    confirm_pw
                )

                if ok:
                    st.success(message)
                else:
                    st.error(message)

    # --------------------------------------------------------
    # LOGOUT
    # --------------------------------------------------------

    st.divider()

    left, right = st.columns([5, 1])

    with left:
        st.caption(f"Signed in as {username} · {role}")

    with right:

        if st.button("LOG OUT", use_container_width=True):

            log_event(
                username,
                "LOGOUT",
                "SUCCESS",
                "LOW",
                "User logged out"
            )

            st.session_state.authenticated = False
            st.session_state.nx_username = ""
            st.session_state.nx_role = ""

            st.rerun()


# ============================================================
# LOGIN / REGISTER
# ============================================================

else:

    login_tab, register_tab = st.tabs([
        "🔐 SECURE LOGIN",
        "📝 CREATE ACCOUNT"
    ])

    # Login
    with login_tab:

        st.markdown("""
        <div class="nx-card">
            <div class="nx-kicker">IDENTITY VERIFICATION</div>
            <h3 style="margin-top:5px;color:#172033;">
                Sign in to NEXUS
            </h3>
            <p style="color:#64748b;">
                Enter your account details to access the secure portal.
            </p>
        </div>
        """, unsafe_allow_html=True)

        with st.form("login_form"):

            login_username = st.text_input(
                "Username",
                placeholder="Enter your username"
            )

            login_password = st.text_input(
                "Password",
                type="password",
                placeholder="Enter your password"
            )

            login_submit = st.form_submit_button(
                "AUTHENTICATE",
                use_container_width=True
            )

        if login_submit:

            clean, error = validate_username(login_username)

            if error:
                st.error(error)

            elif not login_password:
                st.warning("Password enter karein.")

            else:

                ok, message, user = authenticate(
                    clean,
                    login_password
                )

                if ok:

                    st.session_state.authenticated = True
                    st.session_state.nx_username = user["username"]
                    st.session_state.nx_role = user["role"]

                    st.rerun()

                else:
                    st.error(message)

    # Registration
    with register_tab:

        st.markdown("""
        <div class="nx-card">
            <div class="nx-kicker">NEW USER</div>
            <h3 style="margin-top:5px;color:#172033;">
                Create a student account
            </h3>
            <p style="color:#64748b;">
                Choose a username and a strong password.
            </p>
        </div>
        """, unsafe_allow_html=True)

        with st.form("register_form"):

            new_username = st.text_input(
                "Choose username",
                placeholder="e.g. student01"
            )

            new_password = st.text_input(
                "Create password",
                type="password"
            )

            confirm_password = st.text_input(
                "Confirm password",
                type="password"
            )

            register_submit = st.form_submit_button(
                "CREATE ACCOUNT",
                use_container_width=True
            )

        if register_submit:

            ok, message = register_user(
                new_username,
                new_password,
                confirm_password
            )

            if ok:
                st.success(message)
            else:
                st.error(message)


# ============================================================
# FOOTER
# ============================================================

st.divider()

st.markdown(
    '<div class="nx-footer">'
    'NEXUS × LOGSHIELD · CYBER SECURITY PROJECT · Secure authentication demo'
    '</div>',
    unsafe_allow_html=True
)
