"""Start the whole system with ONE command:   python run_all.py

  Mosquitto broker  ->  broker set-up  ->  pipeline (gateway)  ->  dashboard
Press Ctrl+C to stop everything. Logs are written to data/logs/.
"""
import socket
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from src.broker_tools import CONF_PATH, BrokerToolsError, start_broker_process   # noqa: E402
from src.config_loader import DATA_DIR, ConfigError, load_config, load_secrets    # noqa: E402

LOGS = DATA_DIR / "logs"


def wait_for_port(host, port, seconds=15):
    end = time.time() + seconds
    while time.time() < end:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.3)
    return False


def main():
    try:
        cfg = load_config()
        load_secrets()
        if not CONF_PATH.exists() or not cfg.model_path.exists():
            raise ConfigError("Project is not set up yet. Run first:  python scripts/init_project.py")
    except ConfigError as exc:
        print(f"ERROR: {exc}")
        sys.exit(1)

    LOGS.mkdir(parents=True, exist_ok=True)
    procs = []
    try:
        print("[1/4] Starting Mosquitto broker ...")
        broker = start_broker_process(cfg)
        procs.append(broker)
        if not wait_for_port(cfg.broker["host"], cfg.broker["port"]):
            raise BrokerToolsError("Broker did not start. Is another Mosquitto already using port 1883?")

        print("[2/4] Setting up broker users, roles and devices ...")
        time.sleep(1)
        from setup_broker import setup
        setup(cfg, log=lambda s: print("   ", s))

        print("[3/4] Starting the pipeline (gateway) ...")
        pipe_log = open(LOGS / "pipeline.log", "w", encoding="utf-8")
        pipe = subprocess.Popen([sys.executable, "-u", "-m", "src.pipeline"], cwd=str(ROOT),
                                stdout=pipe_log, stderr=subprocess.STDOUT)
        procs.append(pipe)
        time.sleep(3)
        if pipe.poll() is not None:
            raise RuntimeError("Pipeline stopped immediately. See data/logs/pipeline.log")

        print("[4/4] Starting the dashboard ...")
        dash_log = open(LOGS / "dashboard.log", "w", encoding="utf-8")
        dash = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "dashboard/app.py",
                                 "--server.headless", "true", "--browser.gatherUsageStats", "false"],
                                cwd=str(ROOT), stdout=dash_log, stderr=subprocess.STDOUT)
        procs.append(dash)
        time.sleep(4)
        url = "http://localhost:8501"
        webbrowser.open(url)
        print(f"\nZeroTrust-X is running.  Dashboard: {url}\nPress Ctrl+C to stop everything.\n")
        while True:
            time.sleep(2)
            for p, name in ((broker, "broker"), (pipe, "pipeline"), (dash, "dashboard")):
                if p.poll() is not None:
                    raise RuntimeError(f"The {name} stopped unexpectedly. Check data/logs/ .")
    except KeyboardInterrupt:
        print("\nStopping ...")
    except (BrokerToolsError, ConfigError, RuntimeError, Exception) as exc:
        print(f"ERROR: {exc}")
    finally:
        # also stop a simulator started from the dashboard
        try:
            import psutil
            for p in psutil.process_iter(["cmdline"]):
                if p.info["cmdline"] and "src.simulator" in " ".join(p.info["cmdline"]):
                    p.terminate()
        except Exception:
            pass
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
        print("Stopped.")


if __name__ == "__main__":
    main()
