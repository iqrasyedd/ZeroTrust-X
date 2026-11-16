"""Evaluation (UC-09, FR-26, UR-10): detection AND response metrics."""
from datetime import timedelta

import pandas as pd
import plotly.express as px
import streamlit as st

import common
import ui
from src import evaluation
from src.database import to_db, utcnow


def render():
    cfg = common.get_cfg()
    ui.hero("System Evaluation", "Anomaly detection performance and trust management results")
    window = st.selectbox("Use data from", ["Last 10 minutes", "Last 30 minutes", "Last 2 hours", "All data"], index=3)
    minutes = {"Last 10 minutes": 10, "Last 30 minutes": 30, "Last 2 hours": 120}.get(window)
    since = to_db(utcnow() - timedelta(minutes=minutes)) if minutes else None
    det = evaluation.detection_metrics(cfg.db_path, since)
    res = evaluation.response_metrics(cfg.db_path, since)

    ui.section("🎯 Detection metrics")
    if det is None:
        st.info("No telemetry in this period yet. Start a scenario first.")
    else:
        c = st.columns(4)
        for col, label, key, tone in zip(c, ["Accuracy", "Precision", "Recall", "F1 Score"],
                                         ["accuracy", "precision", "recall", "f1"],
                                         ["cyan", "green", "amber", "blue"]):
            with col:
                ui.card(label, f"{det[key]:.3f}", "Isolation Forest vs ground truth", tone, "📈")
        st.caption(f"{det['total']} valid messages evaluated. Blocked unauthorized actions never reach the detector "
                   "(see History → Event log).")
        cm = pd.DataFrame([[det["tn"], det["fp"]], [det["fn"], det["tp"]]],
                          index=["Actual normal", "Actual attack"],
                          columns=["Predicted normal", "Predicted anomalous"])
        st.write("Confusion matrix")
        st.dataframe(cm)

    ui.section("⏱️ Response metrics")
    fmt = lambda v, f: "n/a" if v is None else f.format(v)
    c = st.columns(4)
    items = [("False quarantine rate", fmt(res["false_quarantine_rate"], "{:.1%}"), "Quarantines of normal behaviour", "red", "🚫"),
             ("Quarantine time", fmt(res["avg_quarantine_time"], "{:.3f} s"), "Detection → Deny-all ACL applied", "amber", "⚡"),
             ("Recovery time", fmt(res["avg_recovery_time"], "{:.0f} s"), "Quarantined → Trusted again", "green", "🔄"),
             ("Re-quarantine success", fmt(res["requarantine_success"], "{:.0%}"), "Relapsing devices caught", "blue", "🛡️")]
    for col, (label, value, desc, tone, icon) in zip(c, items):
        with col:
            ui.card(label, value, desc, tone, icon)
    st.caption(f"Quarantines: {res['quarantines']}  |  completed recoveries: {res['recoveries']}  |  "
               f"probation periods with real misbehaviour: {res['relapse_episodes']}")
    times = {k: v for k, v in (("Quarantine time (s)", res["avg_quarantine_time"]),
                               ("Recovery time (s)", res["avg_recovery_time"])) if v is not None}
    if times:
        fig = px.bar(pd.DataFrame({"Metric": list(times), "Seconds": list(times.values())}), x="Metric", y="Seconds")
        fig.update_traces(marker_color="#18d7e6")
        with st.container(key="panel_evalchart"):
            st.plotly_chart(ui.style_chart(fig, 260), config={"displayModeBar": False})
