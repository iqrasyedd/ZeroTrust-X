"""Shared helpers for the dashboard: config, database queries, system status, simulator control."""
import socket
import sqlite3
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd          # noqa: E402
import psutil                # noqa: E402
import streamlit as st       # noqa: E402

from src.config_loader import DATA_DIR, ConfigError, load_config   # noqa: E402
from src.database import to_db, utcnow                             # noqa: E402
from src.simulator import read_control, write_control              # noqa: E402

# NFR-07: the four states ALWAYS use the same colours
STATE_COLORS = {"Trusted": "#16c98b", "Restricted": "#f59e0b",
                "Quarantined": "#ef4760", "Probation": "#367cf6"}
STATE_TEXT = {"Trusted": "white", "Restricted": "black", "Quarantined": "white", "Probation": "white"}
STATES = list(STATE_COLORS)
PID_FILE = DATA_DIR / "simulator.pid"
SIM_LOG = DATA_DIR / "logs" / "simulator.log"


def get_cfg():
    try:
        return load_config()
    except ConfigError as exc:
        st.error(f"Configuration error: {exc}")
        st.stop()


def query_df(sql, params=()):
    cfg = get_cfg()
    if not cfg.db_path.exists():
        st.error("Database not found. Run:  python scripts/init_project.py")
        st.stop()
    con = sqlite3.connect(str(cfg.db_path), timeout=10)
    try:
        return pd.read_sql_query(sql, con, params=params)
    except Exception as exc:
        st.error(f"Database error: {exc}")
        st.stop()
    finally:
        con.close()


def csv_bytes(df):
    return df.to_csv(index=False).encode("utf-8")


def style_state(df, column="State"):
    def colour(value):
        if value in STATE_COLORS:
            return f"background-color: {STATE_COLORS[value]}; color: {STATE_TEXT[value]}; font-weight: 600"
        return ""
    return df.style.map(colour, subset=[column])


# ------------------------------------------------------------------ devices
def load_devices():
    """Devices of the CURRENT simulation (the first N set in Simulator Control)."""
    cfg = get_cfg()
    df = query_df(
        "SELECT d.device_id AS Device, ROUND(d.current_score, 1) AS Score, d.current_state AS State,"
        " d.current_acl AS ACL, d.state_entered_at AS Since,"
        " (SELECT MAX(received_at) FROM Telemetry t WHERE t.device_id = d.device_id) AS LastSeen,"
        " (SELECT ROUND(anomaly_score, 3) FROM Telemetry t WHERE t.device_id = d.device_id AND t.is_valid = 1"
        "  ORDER BY telemetry_id DESC LIMIT 1) AS Anomaly"
        " FROM Devices d ORDER BY d.device_id")
    ctl = read_control(cfg.control_path) or {}
    if not df.empty:
        # Show the devices of the current simulation; before any run, show all registered devices.
        n = int(ctl.get("devices", cfg.simulator["max_devices"]))
        df = df[df["Device"].str[3:].astype(int) <= n]
    return df.reset_index(drop=True)


# ------------------------------------------------------------ system status
def broker_reachable(timeout=0.4):
    cfg = get_cfg()
    try:
        with socket.create_connection((cfg.broker["host"], cfg.broker["port"]), timeout=timeout):
            return True
    except OSError:
        return False


def pipeline_alive(max_age=5.0):
    try:
        return time.time() - float(get_cfg().heartbeat_path.read_text()) < max_age
    except (OSError, ValueError):
        return False


def system_status():
    """level: ok / warn / down  - used by the top bar and the System Status card."""
    cfg = get_cfg()
    broker, pipe = broker_reachable(), pipeline_alive()
    errors = 0
    if cfg.db_path.exists():
        since = to_db(utcnow() - timedelta(seconds=60))
        errors = int(query_df("SELECT COUNT(*) AS n FROM Event_Log WHERE event_type='error' AND logged_at >= ?",
                              (since,))["n"][0])
    level = "down" if not (broker and pipe) else ("warn" if errors else "ok")
    return {"level": level, "broker": broker, "pipeline": pipe, "errors": errors,
            "simulator": running_pid() is not None}


# --------------------------------------------------------------- simulator
def running_pid():
    try:
        pid = int(PID_FILE.read_text())
        proc = psutil.Process(pid)
        if proc.is_running() and "src.simulator" in " ".join(proc.cmdline()):
            return pid
    except (OSError, ValueError, psutil.Error):
        pass
    return None


def stop_simulator():
    pid = running_pid()
    if pid:
        try:
            psutil.Process(pid).terminate()
            log_event("Dashboard: simulator stopped")
        except psutil.Error:
            pass
    PID_FILE.unlink(missing_ok=True)


def start_simulator(scenario, devices, seed):
    cfg = get_cfg()
    stop_simulator()
    write_control(cfg.control_path, scenario, devices, seed)
    SIM_LOG.parent.mkdir(parents=True, exist_ok=True)
    log = open(SIM_LOG, "w", encoding="utf-8")
    log.write(f"[{time.strftime('%H:%M:%S')}] Dashboard: starting simulator - {devices} devices, "
              f"scenario={scenario}, seed={seed}\n")
    log.flush()
    proc = subprocess.Popen([sys.executable, "-u", "-m", "src.simulator", "--devices", str(devices),
                             "--scenario", scenario, "--seed", str(seed)],
                            cwd=str(ROOT), stdout=log, stderr=subprocess.STDOUT)
    PID_FILE.write_text(str(proc.pid))


def log_event(text):
    """Write one timestamped line to the simulator log shown on Simulator Control."""
    try:
        SIM_LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(SIM_LOG, "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%H:%M:%S')}] {text}\n")
    except OSError:
        pass


def set_scenario(scenario):
    cfg = get_cfg()
    ctl = read_control(cfg.control_path) or {}
    write_control(cfg.control_path, scenario, ctl.get("devices", 5), ctl.get("seed", 42))
    log_event(f"Dashboard: scenario set to '{scenario}' (stays until you press Return to normal)")


def quick_scenario(scenario):
    """Used by the dashboard buttons. Returns a message for st.toast."""
    if not broker_reachable():
        return "Broker not reachable - start the system with python run_all.py", "⚠️"
    if running_pid():
        set_scenario(scenario)
        return f"Scenario changed to: {scenario}", "✅"
    ctl = read_control(get_cfg().control_path) or {}
    start_simulator(scenario, int(ctl.get("devices", 5)), int(ctl.get("seed", 42)))
    return f"Simulator started: {scenario}", "▶️"
