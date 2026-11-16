"""Virtual IoT device simulator (FR-01..FR-06, UC-01, SAF-02).

Run from the dashboard (Simulator Control page) or manually:
    python -m src.simulator --devices 5 --scenario flooding --seed 42
"""
import argparse
import json
import random
import sys
import threading
import time
from datetime import datetime, timezone

import paho.mqtt.client as mqtt

from src.config_loader import DATA_DIR, ConfigError, device_ids, load_config, load_secrets

SCENARIOS = ["normal", "spike", "flooding", "tampered", "unauthorized", "recovery"]
FORBIDDEN_SUB = "zerotrustx/devices/+/telemetry"   # eavesdropping on every device


def topic_for(device_id):
    return f"zerotrustx/devices/{device_id}/telemetry"


def build_payload(device_id, rng, ncfg, label="normal", flood_rate=None, now=None):
    """Build one telemetry message. `label` is the ground truth (FR-05)."""
    value = rng.gauss(ncfg["sensor_mean"], ncfg["sensor_std"])
    rate = max(0.1, rng.gauss(ncfg["rate_mean"], ncfg["rate_std"]))
    padding = 0
    if label == "spike":
        value = ncfg["sensor_mean"] + rng.choice((-1, 1)) * rng.uniform(ncfg["spike_min"], ncfg["spike_max"])
    elif label == "flooding":
        rate = (flood_rate or 30) * rng.uniform(0.9, 1.1)
    elif label == "tampered":
        value = rng.uniform(ncfg["tamper_value_min"], ncfg["tamper_value_max"])
        padding = rng.randint(ncfg["tamper_pad_min"], ncfg["tamper_pad_max"])
    msg = {
        "device_id": device_id,
        "timestamp": (now or datetime.now(timezone.utc)).isoformat(),
        "sensor_value": round(value, 2),
        "msg_rate": round(rate, 2),
        "payload_size": 0,
        "true_label": label,
    }
    if padding:
        msg["padding"] = "x" * padding
    msg["payload_size"] = len(json.dumps(msg, separators=(",", ":")))
    return msg


# ------------------------------------------------------------ control file
def write_control(path, scenario, devices, seed):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"scenario": scenario, "devices": devices, "seed": seed,
                               "updated": time.time()}), encoding="utf-8")
    tmp.replace(path)


def read_control(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


class Control:
    """Shared, thread-safe view of the current scenario."""
    def __init__(self, scenario):
        self.scenario = scenario
        self.since = time.time()

    def set(self, scenario):
        if scenario != self.scenario:
            self.scenario = scenario
            self.since = time.time()


class VirtualDevice(threading.Thread):
    def __init__(self, device_id, index, cfg, password, control, is_attacker, all_ids, seed, stop):
        super().__init__(daemon=True, name=device_id)
        self.device_id, self.cfg, self.control = device_id, cfg, control
        self.is_attacker, self.all_ids, self.stop_event = is_attacker, all_ids, stop
        self.rng = random.Random(seed * 1000 + index)           # NFR-11: reproducible
        self.sim = cfg.simulator
        self.qos = cfg.broker["qos"]
        self.connected = threading.Event()
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=device_id)
        self.client.username_pw_set(device_id, password)
        self.client.on_connect = self._on_connect
        self.client.reconnect_delay_set(1, 5)
        self.client.max_queued_messages_set(2000)
        self.sent = 0
        self._last_forbidden = 0.0
        self._forbidden_toggle = False

    def _on_connect(self, client, userdata, flags, reason_code, properties):
        if reason_code == 0:
            self.connected.set()
        else:
            print(f"[{self.device_id}] connection refused: {reason_code}. "
                  f"Did you run scripts/setup_broker.py?", flush=True)

    def mode(self):
        """What this device does right now: normal / spike / flooding / tampered / unauthorized."""
        scenario = self.control.scenario
        if not self.is_attacker or scenario == "normal":
            return "normal"
        if scenario == "recovery":      # misbehave for a while, then return to normal (FR-04)
            if time.time() - self.control.since < self.sim["recovery_attack_seconds"]:
                return self.sim["recovery_attack_mode"]
            return "normal"
        return scenario

    def publish(self, topic, msg):
        self.client.publish(topic, json.dumps(msg, separators=(",", ":")), qos=self.qos)
        self.sent += 1

    def run(self):
        try:
            self.client.connect(self.cfg.broker["host"], self.cfg.broker["port"], keepalive=30)
        except OSError as exc:
            print(f"[{self.device_id}] cannot reach broker: {exc}", flush=True)
            return
        self.client.loop_start()
        ncfg = self.sim["normal"]
        max_rate = min(self.cfg.MAX_MSG_RATE, self.sim["flood_rate"])      # SAF-02
        while not self.stop_event.is_set():
            mode = self.mode()
            if mode == "flooding":
                label, interval = "flooding", 1.0 / max_rate
                msg = build_payload(self.device_id, self.rng, ncfg, "flooding", flood_rate=max_rate)
            else:
                abnormal = mode in ("spike", "tampered") and self.rng.random() < self.sim["attack_probability"]
                label = mode if abnormal else "normal"
                msg = build_payload(self.device_id, self.rng, ncfg, label)
                interval = 1.0 / ncfg["rate_mean"]
            if self.connected.is_set():
                self.publish(topic_for(self.device_id), msg)
                if mode == "unauthorized":
                    self.try_forbidden()
            self.stop_event.wait(interval)
        self.client.loop_stop()
        self.client.disconnect()

    def try_forbidden(self):
        """Unauthorized publish / subscribe attempts (FR-03). The broker should refuse them."""
        now = time.time()
        if now - self._last_forbidden < self.sim["unauthorized_interval"]:
            return
        self._last_forbidden = now
        self._forbidden_toggle = not self._forbidden_toggle
        if self._forbidden_toggle:
            others = [d for d in self.all_ids if d != self.device_id] or ["dev99"]
            victim = self.rng.choice(others)
            fake = build_payload(victim, self.rng, self.sim["normal"], "unauthorized")
            self.publish(topic_for(victim), fake)          # spoof another device's topic
        else:
            self.client.subscribe(FORBIDDEN_SUB, qos=1)    # eavesdrop on everyone


def stamp(text):
    return f"[{time.strftime('%H:%M:%S')}] {text}"


def pick_attackers(ids, seed, fraction):
    n = max(1, round(len(ids) * fraction))
    return set(random.Random(seed).sample(ids, min(n, len(ids))))


def main():
    parser = argparse.ArgumentParser(description="ZeroTrust-X virtual device simulator")
    parser.add_argument("--devices", type=int, default=5)
    parser.add_argument("--scenario", choices=SCENARIOS, default="normal")   # SAF-02: default normal
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    try:
        cfg = load_config()
        secrets = load_secrets()
    except ConfigError as exc:
        print(f"CONFIG ERROR: {exc}")
        sys.exit(1)

    ids = device_ids(cfg)[: max(1, min(args.devices, cfg.simulator["max_devices"]))]
    attackers = pick_attackers(ids, args.seed, cfg.simulator["attacker_fraction"])
    write_control(cfg.control_path, args.scenario, len(ids), args.seed)
    control = Control(args.scenario)
    stop = threading.Event()
    devices = []
    for i, dev_id in enumerate(ids):
        pw = secrets["devices"].get(dev_id)
        if not pw:
            print(f"No password for {dev_id}. Run scripts/setup_broker.py first.")
            sys.exit(1)
        devices.append(VirtualDevice(dev_id, i, cfg, pw, control, dev_id in attackers, ids, args.seed, stop))
    print(stamp(f"Simulator started: {len(ids)} devices, scenario={args.scenario}, seed={args.seed}, "
                f"misbehaving devices={sorted(attackers)}"), flush=True)
    for d in devices:
        d.start()
    last_report, last_counts = time.time(), {}
    try:
        while True:
            time.sleep(0.5)
            ctl = read_control(cfg.control_path)
            if ctl and ctl.get("scenario") in SCENARIOS:
                if ctl["scenario"] != control.scenario:
                    print(stamp(f"Scenario changed to: {ctl['scenario']}"), flush=True)
                control.set(ctl["scenario"])
            if time.time() - last_report >= 5:
                last_report = time.time()
                parts = []
                for d in devices:
                    rate = (d.sent - last_counts.get(d.device_id, 0)) / 5.0
                    last_counts[d.device_id] = d.sent
                    conn = "" if d.connected.is_set() else " NOT-CONNECTED"
                    parts.append(f"{d.device_id}:{d.mode()}@{rate:.1f}msg/s{conn}")
                print(stamp(f"scenario={control.scenario} | " + "  ".join(parts)), flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        time.sleep(0.5)
        print(stamp("Simulator stopped."), flush=True)


if __name__ == "__main__":
    main()
