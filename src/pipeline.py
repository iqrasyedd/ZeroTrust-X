"""The ZeroTrust-X gateway: validate -> detect -> trust -> ACL  (UC-02 .. UC-06).

Run it with:   python -m src.pipeline

Threads:  MQTT receiver  |  broker-log watcher  |  1-second timer  |  ONE worker
All events go through a queue to the single worker, so the database and the trust
logic are never touched by two threads at once.
"""
import os
import queue
import re
import sys
import threading
import time
import traceback

import paho.mqtt.client as mqtt

from src.acl_manager import ACLError, ACLManager, BrokerUnreachable
from src.config_loader import ConfigError, load_config, load_secrets, device_ids
from src.database import Database, utcnow
from src.detector import AnomalyDetector, ModelNotFoundError
from src.simulator import read_control
from src.trust_manager import TrustManager
from src.validator import validate_message

TELEMETRY_FILTER = "zerotrustx/devices/+/telemetry"

RE_DENIED_PUB = re.compile(r"Denied PUBLISH from (\S+) \(.*?'([^']*)'")
RE_SUB_START = re.compile(r"Received SUBSCRIBE from (\S+)")
RE_SUB_FILTER = re.compile(r"^\d+: \t(\S+) \(QoS \d\)")
RE_SUB_GRANTED = re.compile(r"^\d+: (\S+) \d+ (\S+)\s*$")
RE_SUB_END = re.compile(r"Sending SUBACK to (\S+)")
RE_NOT_AUTH = re.compile(r"Client (\S+) disconnected, not authorised")


class LogWatcher(threading.Thread):
    """Reads Mosquitto's log file and reports actions the broker BLOCKED (FR-14).

    * "Denied PUBLISH from X ... 'topic'"  -> blocked publish
    * "Received SUBSCRIBE" without a matching "granted" line -> blocked subscribe
    * "Client X disconnected, not authorised" -> unknown client (SEC-03)
    """
    def __init__(self, path, emit, stop):
        super().__init__(daemon=True, name="log-watcher")
        self.path, self.emit, self.stop_event = path, emit, stop
        self.pending = {}     # client -> {"filters": [...], "granted": set()}

    def run(self):
        f, buf = None, b""
        while not self.stop_event.is_set():
            try:
                if f is None:
                    if not self.path.exists():
                        time.sleep(0.5)
                        continue
                    f = open(self.path, "rb")
                    f.seek(0, os.SEEK_END)                   # only look at NEW lines
                chunk = f.readline()
                if not chunk:
                    if self.path.stat().st_size < f.tell():  # log was truncated/rotated
                        f.seek(0)
                    time.sleep(0.05)
                    continue
                buf += chunk
                if not buf.endswith(b"\n"):
                    continue
                line, buf = buf.decode("utf-8", errors="replace").rstrip("\r\n"), b""
                self.parse(line)
            except Exception:                                # never die silently
                f = None
                time.sleep(1)

    def parse(self, line):
        now = utcnow()
        m = RE_DENIED_PUB.search(line)
        if m:
            self.emit(("blocked", m.group(1), "publish", m.group(2), now))
            return
        m = RE_NOT_AUTH.search(line)
        if m:
            self.emit(("unauthorised", m.group(1), "connect", "", now))
            return
        m = RE_SUB_START.search(line)
        if m:
            self.pending[m.group(1)] = {"filters": [], "granted": set()}
            return
        m = RE_SUB_END.search(line)
        if m:
            info = self.pending.pop(m.group(1), None)
            if info:
                for flt in info["filters"]:
                    if flt not in info["granted"]:
                        self.emit(("blocked", m.group(1), "subscribe", flt, now))
            return
        if self.pending:
            m = RE_SUB_FILTER.match(line)
            if m:
                for info in self.pending.values():
                    info["filters"].append(m.group(1))
                return
            m = RE_SUB_GRANTED.match(line)
            if m and m.group(1) in self.pending:
                self.pending[m.group(1)]["granted"].add(m.group(2))


class Pipeline:
    def __init__(self, cfg, secrets):
        self.cfg, self.secrets = cfg, secrets
        self.db = Database(cfg.db_path)
        self.detector = AnomalyDetector.load(cfg.model_path)
        self.acl = ACLManager(cfg, secrets)
        self.trust = TrustManager(cfg, self.db, self.acl.apply_profile)
        self.queue = queue.Queue()
        self.stop_event = threading.Event()
        self.stats = {"messages": 0, "ms_total": 0.0, "rejected": 0, "blocked": 0}
        self._ctl_cache = (0.0, "normal")
        self._service_users = {cfg.broker["admin_user"], cfg.broker["gateway_user"], "ztx-acl-manager"}
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=cfg.broker["gateway_user"])
        self.client.username_pw_set(cfg.broker["gateway_user"], secrets["gateway"])
        self.client.on_connect = self._on_connect
        self.client.on_message = lambda c, u, m: self.queue.put(("telemetry", m.topic, bytes(m.payload), utcnow()))
        self.client.reconnect_delay_set(1, 5)

    # ------------------------------------------------------------- start-up
    def start(self):
        self.acl.connect()
        n = self.trust.reconcile_acls()
        print(f"[pipeline] ACLs reconciled for {n} devices", flush=True)
        try:
            self.client.connect(self.cfg.broker["host"], self.cfg.broker["port"], keepalive=30)
        except OSError as exc:
            raise BrokerUnreachable(f"Broker not reachable: {exc}")
        self.client.loop_start()
        LogWatcher(self.cfg.log_path, self.queue.put, self.stop_event).start()
        threading.Thread(target=self._timer, daemon=True, name="timer").start()
        print("[pipeline] running. Press Ctrl+C to stop.", flush=True)
        self._worker()

    def _on_connect(self, client, userdata, flags, reason_code, properties):
        if reason_code == 0:
            client.subscribe(TELEMETRY_FILTER, qos=self.cfg.broker["qos"])
            print("[pipeline] gateway connected, listening on", TELEMETRY_FILTER, flush=True)
        else:
            print(f"[pipeline] gateway login refused ({reason_code}). Run scripts/setup_broker.py", flush=True)
            self.db.log_event("error", None, "ztx-gateway", None, f"gateway login refused: {reason_code}")

    def _timer(self):
        last_stats = time.time()
        while not self.stop_event.is_set():
            time.sleep(1)
            self.queue.put(("tick",))
            try:                                   # lets the dashboard show "System Online"
                self.cfg.heartbeat_path.write_text(str(time.time()))
            except OSError:
                pass
            if time.time() - last_stats >= 15 and self.stats["messages"]:
                s = self.stats
                print(f"[pipeline] {s['messages']} msgs, avg {s['ms_total'] / s['messages']:.1f} ms/msg, "
                      f"rejected={s['rejected']}, blocked={s['blocked']}", flush=True)
                last_stats = time.time()

    # --------------------------------------------------------------- worker
    def _worker(self):
        try:
            while True:
                try:
                    ev = self.queue.get(timeout=0.5)
                except queue.Empty:
                    continue
                try:
                    kind = ev[0]
                    if kind == "telemetry":
                        self.process_telemetry(ev[1], ev[2], ev[3])
                    elif kind == "blocked":
                        self.process_blocked(*ev[1:])
                    elif kind == "unauthorised":
                        self.db.log_event("blocked action", None, ev[1], None,
                                          "unknown client refused by broker (bad or unknown credentials)", ev[4])
                    elif kind == "tick":
                        self.trust.tick()
                except Exception:        # NFR-06: log, show on dashboard, keep running
                    self.db.log_event("error", None, None, None, traceback.format_exc(limit=3)[-900:])
        except KeyboardInterrupt:
            print("\n[pipeline] stopping...", flush=True)
            self.stop_event.set()

    def _run_name(self):
        ts, name = self._ctl_cache
        if time.time() - ts > 1.0:
            ctl = read_control(self.cfg.control_path)
            name = ctl.get("scenario", "normal") if ctl else "normal"
            self._ctl_cache = (time.time(), name)
        return name

    def process_telemetry(self, topic, payload, received_at):
        """UC-02: one message through validation, detection and trust (NFR-01)."""
        t0 = time.perf_counter()
        self.trust.acl_ms = 0.0
        res = validate_message(topic, payload, self.db.device_ids(), self.cfg.validation)
        run = self._run_name()
        if not res.ok:                                           # FR-09
            self.stats["rejected"] += 1
            dev_id = None if res.unknown_device else res.topic_device_id
            self.db.log_event("rejected message", dev_id, res.topic_device_id or None, topic,
                              res.reason, received_at)
            if dev_id:                                           # known device: keep an is_valid=0 row
                self.db.insert_telemetry(dev_id, run, topic, None, None, None, False, None, False,
                                         res.data.get("true_label") if isinstance(res.data, dict) else None,
                                         received_at)
            return
        d = res.data
        try:
            score = self.detector.score(d["sensor_value"], d["msg_rate"], d["payload_size"])
        except Exception as exc:                                 # SEC-05
            self.db.log_event("error", d["device_id"], None, topic, f"detector failure: {exc}")
            self.trust.restrict_on_failure(d["device_id"], "detector failure")
            return
        anomalous = score > self.cfg.ANOMALY_THRESHOLD
        self.db.insert_telemetry(d["device_id"], run, topic, d["sensor_value"], d["msg_rate"],
                                 int(d["payload_size"]), True, score, anomalous, d["true_label"], received_at)
        self.trust.handle_message(d["device_id"], anomalous, score, d["true_label"])
        total_ms = (time.perf_counter() - t0) * 1000
        acl_ms = self.trust.acl_ms
        # NFR-01 covers validation + scoring + trust update. Applying the ACL at the broker is
        # a separate requirement (NFR-02, 5 s), so that time is measured on its own.
        ms = total_ms - acl_ms
        if acl_ms > self.cfg.broker["acl_timeout_seconds"] * 1000:
            self.db.log_event("error", d["device_id"], None, topic, f"NFR-02 violated: ACL took {acl_ms:.0f} ms")
        self.stats["messages"] += 1
        self.stats["ms_total"] += ms
        if ms > 1000:
            self.db.log_event("error", d["device_id"], None, topic, f"NFR-01 violated: {ms:.0f} ms")

    def process_blocked(self, client_id, kind, topic, observed_at):
        """UC-06: the broker blocked an action (FR-14)."""
        dev = self.db.get_device(client_id)
        if dev is None:
            if client_id not in self._service_users and not client_id.startswith("auto-"):
                self.db.log_event("blocked action", None, client_id, topic,
                                  f"{kind} blocked for unregistered client", observed_at)
            return
        self.stats["blocked"] += 1
        self.db.log_event("blocked action", client_id, client_id, topic,
                          f"{kind} denied by broker ACL (profile {dev['current_acl']}, state {dev['current_state']})",
                          observed_at)
        self.trust.handle_blocked_action(client_id, observed_at=observed_at)


def main():
    try:
        cfg = load_config()
        secrets = load_secrets()
        pipe = Pipeline(cfg, secrets)
        pipe.start()
    except ConfigError as exc:
        print(f"CONFIG ERROR: {exc}")
        sys.exit(1)
    except ModelNotFoundError as exc:
        print(f"ERROR: {exc}")
        sys.exit(1)
    except (BrokerUnreachable, ACLError) as exc:
        print(f"ERROR: {exc}\nStart the complete system with: python run_all.py.")
        sys.exit(1)


if __name__ == "__main__":
    main()
