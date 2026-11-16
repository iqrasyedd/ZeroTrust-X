"""Simulator Control (UC-01, FR-04, FR-06, UR-01, SAF-02)."""
import streamlit as st

import common
import ui
from src.simulator import SCENARIOS, read_control, write_control


def render():
    cfg = common.get_cfg()
    ui.hero("Simulator Control", "Configure virtual IoT devices and run behaviour scenarios")
    st.caption("Virtual devices only. Attack scenarios run only when you select them - the default is normal.")
    max_dev = cfg.simulator["max_devices"]
    ctl = read_control(cfg.control_path) or {}
    running = common.running_pid() is not None
    # Widgets forget their value when you leave this page, so start from what the simulator is really doing.
    cur_scn = ctl.get("scenario", "normal") if running else "normal"
    cur_dev = int(ctl.get("devices", 5)) if ctl else 5
    cur_dev = max(3, min(cur_dev, max_dev))
    cur_seed = int(ctl.get("seed", 42)) if ctl else 42
    with st.container(key="panel_simcfg"):
        c1, c2, c3 = st.columns(3)
        scenario = c1.selectbox("Scenario", SCENARIOS,
                                index=SCENARIOS.index(cur_scn) if cur_scn in SCENARIOS else 0,
                                key=f"sim_scn_{cur_scn}_{running}",
                                help="spike / flooding / tampered / unauthorized: some devices misbehave until you "
                                     "return to normal.  recovery: they misbehave briefly, then behave normally.")
        devices = c2.slider("Number of devices", 3, max_dev, cur_dev, key=f"sim_dev_{cur_dev}_{running}")
        seed = c3.number_input("Random seed", min_value=0, value=cur_seed, step=1, key=f"sim_seed_{cur_seed}_{running}")
        b1, b2, b3, b4 = st.columns(4)
        if b1.button("▶ Start"):
            common.start_simulator(scenario, devices, int(seed))
            st.rerun()
        if b2.button("🔀 Apply scenario"):
            if common.running_pid():
                # Keep the device count / seed of the running simulator; only the scenario changes.
                write_control(cfg.control_path, scenario, ctl.get("devices", devices), ctl.get("seed", int(seed)))
                common.log_event(f"Dashboard: scenario applied -> '{scenario}' (stays until Return to normal)")
                if devices != ctl.get("devices", devices):
                    st.warning("The device count only changes on Stop -> Start. Scenario was applied to the running devices.")
                st.rerun()
            else:
                st.warning("The simulator is not running. Press Start.")
        if b3.button("↩ Return to normal"):
            if common.running_pid():
                common.set_scenario("normal")
                st.rerun()
            else:
                st.warning("The simulator is not running.")
        if b4.button("■ Stop"):
            common.stop_simulator()
            st.rerun()

    if not common.broker_reachable():
        st.error("Broker not reachable - start the system with  python run_all.py")

    @st.fragment(run_every=3)
    def status_and_log():
        ctl2 = read_control(cfg.control_path) or {}
        if common.running_pid():
            st.success(f"Status: running - {ctl2.get('devices', '?')} devices, {ctl2.get('scenario', '?')} scenario")
        else:
            st.info("Status: stopped")
        with st.expander("Simulator output", expanded=True):
            if common.SIM_LOG.exists():
                text = common.SIM_LOG.read_text(encoding="utf-8", errors="replace")
                lines = text.splitlines()[-40:]
                st.code("\n".join(lines) or "(no output yet)")
            else:
                st.code("(no output yet - press Start)")

    status_and_log()
