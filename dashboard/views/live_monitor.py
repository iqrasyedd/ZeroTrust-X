"""Live Monitor (UC-07, FR-24): refreshes automatically every REFRESH_INTERVAL."""
import pandas as pd
import plotly.express as px
import streamlit as st

import common
import ui


def render():
    cfg = common.get_cfg()
    ui.hero("Live Monitor", "Continuous monitoring of virtual IoT device behaviour and trust status")
    with st.expander("What do the trust states mean?"):
        st.markdown(
            "- 🟢 **Trusted** - full access (score ≥ T1)\n"
            "- 🟡 **Restricted** - own telemetry + own command topic only (score < T1)\n"
            "- 🔴 **Quarantined** - no MQTT access at all (score < T2); after QUARANTINE_TIME it gets a second chance\n"
            "- 🔵 **Probation** - may only publish its own telemetry; one anomaly sends it back to Quarantined, "
            "a clean PROBATION_TIME restores it to Trusted")

    @st.fragment(run_every=cfg.REFRESH_INTERVAL)
    def body():
        status = common.system_status()
        if not status["broker"]:
            st.error("Broker not reachable - start it with  python run_all.py")
        elif not status["pipeline"]:
            st.warning("Trust pipeline is not running - devices are not being evaluated.")
        errors = common.query_df(
            "SELECT logged_at, details FROM Event_Log WHERE event_type = 'error' ORDER BY log_id DESC LIMIT 3")
        for row in errors.itertuples():
            st.warning(f"System error at {row.logged_at[:19]} UTC: {row.details[:200]}")

        dev = common.load_devices()
        if dev.empty:
            st.info("No devices registered yet. Run  python run_all.py")
            return
        ui.section("📡 Device Trust Status")
        ui.device_table(dev, key="live", show_anomaly=True)
        ui.device_detail()

        ui.section("📈 Live telemetry")
        ids = dev["Device"].tolist()
        active = dev.loc[dev["LastSeen"].notna(), "Device"].tolist()
        # Re-select all active devices whenever the device list changes (e.g. 5 -> 6 devices).
        sig = tuple(active)
        if st.session_state.get("plot_sig") != sig:
            st.session_state["plot_sig"] = sig
            st.session_state["plot_devices"] = active
        choice = st.multiselect("Devices to plot", ids, key="plot_devices")
        if not choice:
            st.info("Select at least one device (and start the simulator).")
            return
        marks = ",".join("?" * len(choice))
        tel = common.query_df(
            f"SELECT device_id, received_at, sensor_value, anomaly_score FROM Telemetry WHERE is_valid = 1"
            f" AND device_id IN ({marks}) AND telemetry_id > (SELECT COALESCE(MAX(telemetry_id), 0) - 400 FROM Telemetry)"
            f" ORDER BY telemetry_id", tuple(choice))
        if tel.empty:
            st.info("No telemetry yet. Start a scenario with the Dashboard buttons or Simulator Control.")
            return
        tel["Time"] = pd.to_datetime(tel["received_at"]).dt.floor("s")
        left, right = st.columns(2)
        with left:
            with st.container(key="panel_tel1"):
                st.markdown('<div class="ztx-ptitle">Sensor value</div>', unsafe_allow_html=True)
                fig = px.line(tel.groupby(["Time", "device_id"], as_index=False)["sensor_value"].last(),
                              x="Time", y="sensor_value", color="device_id")
                st.plotly_chart(ui.style_chart(fig, 300), config={"displayModeBar": False})
        with right:
            with st.container(key="panel_tel2"):
                st.markdown(f'<div class="ztx-ptitle">Anomaly score (threshold {cfg.ANOMALY_THRESHOLD})</div>',
                            unsafe_allow_html=True)
                fig = px.line(tel.groupby(["Time", "device_id"], as_index=False)["anomaly_score"].max(),
                              x="Time", y="anomaly_score", color="device_id")
                fig.add_hline(y=cfg.ANOMALY_THRESHOLD, line_dash="dash", line_color="#ef4760")
                st.plotly_chart(ui.style_chart(fig, 300), config={"displayModeBar": False})

    body()
