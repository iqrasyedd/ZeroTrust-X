"""Dashboard (home) - the page shown in the approved mockup."""
import time
from datetime import datetime

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

import common
import ui

CARD_STYLE = {  # state: (tone, icon, description, spark colour)
    "Trusted": ("green", "✅", "Normal State", "#16c98b"),
    "Restricted": ("amber", "⚠️", "Limited Access", "#f59e0b"),
    "Quarantined": ("red", "☣️", "Isolated Device", "#ef4760"),
    "Probation": ("blue", "⏳", "Second Chance", "#367cf6"),
}


def _trend(dev):
    """Keeps a short live history (this browser session) for the sparklines and the line chart."""
    trend = st.session_state.setdefault("trend", [])
    if not trend or time.time() - trend[-1]["ts"] >= 1.5:
        row = {"ts": time.time(), "Time": datetime.now(), "Average trust score": float(dev["Score"].mean())}
        row.update({s: int((dev["State"] == s).sum()) for s in common.STATES})
        trend.append(row)
        del trend[:-90]
    return trend


def _quick(scenario):
    msg, icon = common.quick_scenario(scenario)
    st.toast(msg, icon=icon)


def render():
    cfg = common.get_cfg()

    @st.fragment(run_every=cfg.REFRESH_INTERVAL)
    def body():
        # Reference design: branded network banner directly below the top status bar.
        ui.hero("ZeroTrust-X", "Smart IoT Security. Zero Trust Approach.")
        dev = common.load_devices()
        if dev.empty:
            st.info("No devices yet. Start the whole system with  python run_all.py")
            return
        trend = _trend(dev)
        counts = dev["State"].value_counts()
        total = len(dev)

        # Match the supplied reference image: exactly four top summary cards.
        # Probation remains visible in the distribution legend and device table.
        visible_states = ["Trusted", "Restricted", "Quarantined"]
        cols = st.columns(4)
        with cols[0]:
            ui.card("Total Devices", total, "Registered Devices", "cyan", "🖥️")
        for col, state in zip(cols[1:], visible_states):
            tone, icon, desc, colour = CARD_STYLE[state]
            with col:
                ui.card(state, int(counts.get(state, 0)), desc, tone, icon,
                        series=[t[state] for t in trend[-30:]], color=colour)

        st.markdown('<div style="height:6px"></div>', unsafe_allow_html=True)
        c_line, c_pie, c_sim = st.columns([1.45, 1.25, 0.9])

        with c_line:
            with st.container(key="panel_trend"):
                st.markdown('<div class="ztx-ptitle">📊 Trust Score Overview</div>', unsafe_allow_html=True)
                df = pd.DataFrame(trend)
                fig = px.line(df, x="Time", y="Average trust score", markers=True)
                fig.update_traces(line=dict(color="#18d7e6", width=3), marker=dict(size=7, color="#18d7e6"),
                                  fill="tozeroy", fillcolor="rgba(24,215,230,.12)")
                fig.update_yaxes(range=[0, 100], title=None)
                fig.update_xaxes(title=None)
                st.plotly_chart(ui.style_chart(fig, 215), config={"displayModeBar": False})
                st.caption("Average trust score of all devices, sampled live while this page is open.")

        with c_pie:
            with st.container(key="panel_pie"):
                st.markdown('<div class="ztx-ptitle">🥧 Device Status Distribution</div>', unsafe_allow_html=True)
                p1, p2 = st.columns([1.1, 1])
                present = [s for s in common.STATES if counts.get(s, 0)]
                fig = go.Figure(go.Pie(labels=present, values=[int(counts[s]) for s in present], hole=0.68,
                                       marker=dict(colors=[common.STATE_COLORS[s] for s in present],
                                                   line=dict(color="#0d192d", width=2)),
                                       textinfo="none", sort=False, showlegend=False))
                pct = round(100 * counts.get("Trusted", 0) / total)
                fig.add_annotation(text=f"<b>{pct}%</b><br>Trusted", showarrow=False,
                                   font=dict(size=17, color="#fff"))
                p1.plotly_chart(ui.style_chart(fig, 215), config={"displayModeBar": False})
                legend = "".join(
                    f'<div><span class="dot" style="background:{common.STATE_COLORS[s]}"></span>{s}'
                    f'<b>{round(100 * counts.get(s, 0) / total)}%</b></div>' for s in common.STATES)
                p2.markdown(f'<div class="ztx-legend">{legend}</div>', unsafe_allow_html=True)

        with c_sim:
            with st.container(key="panel_sim"):
                st.markdown('<div class="ztx-ptitle">▶ Simulator Control</div>', unsafe_allow_html=True)
                st.caption("Generate test scenarios")
                if st.button("▶  Normal Scenario", key="btn_normal"):
                    _quick("normal")
                if st.button("⚡  Attack Scenario", key="btn_attack"):
                    _quick("flooding")
                if st.button("↻  Recovery Scenario", key="btn_recovery"):
                    _quick("recovery")

        c_tab, c_stat = st.columns([2.4, 0.9])
        with c_tab:
            ui.section("🖥️ Device Trust Status")
            ui.device_table(dev, key="dash")
        with c_stat:
            ui.section("&nbsp;")
            s = common.system_status()
            ok = lambda v: "✅" if v else "❌"
            head = {"ok": ("ok", "All Systems Operational"), "warn": ("warn", "Running - errors logged"),
                    "down": ("down", "Attention needed")}[s["level"]]
            with st.container(key="panel_status"):
                st.markdown(
                    f'<div class="ztx-status"><div class="shield">🛡️</div><b style="font-size:18px;color:#fff">'
                    f'System Status</b><div class="{head[0]}">{head[1]}</div><ul>'
                    f'<li>{ok(s["broker"])} MQTT broker</li><li>{ok(s["pipeline"])} Trust pipeline</li>'
                    f'<li>{"▶️ Simulator running" if s["simulator"] else "⏹️ Simulator stopped"}</li>'
                    f'<li>{"✅" if not s["errors"] else "⚠️"} {s["errors"]} errors in the last minute</li></ul></div>',
                    unsafe_allow_html=True)
        ui.device_detail()

    body()
