"""ZeroTrust-X dashboard entry point:  streamlit run dashboard/app.py

Login page first (operator account). After login: Dashboard, Live Monitor, History,
Evaluation, Simulator Control. Logout is in the sidebar.
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import streamlit as st   # noqa: E402

st.set_page_config(page_title="ZeroTrust-X", page_icon="🛡️", layout="wide")

import common            # noqa: E402
import ui                # noqa: E402
from src import auth     # noqa: E402
from views import evaluation, history, live_monitor, overview, simulator_control   # noqa: E402

MAX_ATTEMPTS, LOCK_SECONDS = 5, 30
PAGES = {
    "Dashboard": ("⌂", overview.render),
    "Live Monitor": ("⌁", live_monitor.render),
    "History": ("◷", history.render),
    "Evaluation": ("▥", evaluation.render),
    "Simulator Control": ("▶", simulator_control.render),
}

ui.inject_css()


@st.fragment(run_every=3)
def top():
    ui.topbar(common.system_status(), st.session_state.get("operator"))


def login_page():
    top()
    ui.hero("ZeroTrust-X", "Smart IoT Security. Zero Trust Approach.")
    _, mid, _ = st.columns([1, 1.1, 1])
    with mid:
        with st.container(key="panel_login"):
            st.markdown('<p class="ztx-login-title">🔒 Operator Login</p>', unsafe_allow_html=True)
            st.caption("Sign in to access the device monitoring dashboard.")
            if not auth.has_operators():
                st.error("Private operator credentials file is missing or incomplete: data/operator_credentials.txt")
                return
            locked_until = st.session_state.get("locked_until", 0)
            if time.time() < locked_until:
                st.error(f"Too many failed attempts. Try again in {int(locked_until - time.time())} s.")
                return
            with st.form("login"):
                user = st.text_input("Operator ID (e.g. CS-008)")
                password = st.text_input("Password", type="password")
                submitted = st.form_submit_button("Login")
            if submitted:
                if auth.verify(user, password):
                    st.session_state["operator"] = auth.operator_name(user)
                    st.session_state["failed"] = 0
                    st.rerun()
                else:
                    st.session_state["failed"] = st.session_state.get("failed", 0) + 1
                    if st.session_state["failed"] >= MAX_ATTEMPTS:
                        st.session_state["locked_until"] = time.time() + LOCK_SECONDS
                        st.session_state["failed"] = 0
                    st.error("Incorrect username or password.")


if not st.session_state.get("operator"):
    login_page()
    st.stop()

ui.sidebar_logo()
st.session_state.setdefault("nav", "Dashboard")
for page_name, (page_icon, _) in PAGES.items():
    if st.sidebar.button(
        f"{page_icon}   {page_name}",
        key=f"nav_{page_name.lower().replace(' ', '_')}",
        use_container_width=True,
    ):
        st.session_state["nav"] = page_name
        st.rerun()

choice = st.session_state["nav"]
active_key = "nav_" + choice.lower().replace(" ", "_")
st.sidebar.markdown(
    f"<style>section[data-testid='stSidebar'] .st-key-{active_key} button"
    "{background:linear-gradient(100deg,#1d62e6,#1646b8)!important;"
    "color:#fff!important;border-color:#2877ed!important;}</style>",
    unsafe_allow_html=True,
)
st.sidebar.markdown("<hr>", unsafe_allow_html=True)
if st.sidebar.button("⇥  Logout", key="btn_logout", use_container_width=True):
    st.session_state.clear()
    st.rerun()
ui.sidebar_footer()

top()
PAGES[choice][1]()
