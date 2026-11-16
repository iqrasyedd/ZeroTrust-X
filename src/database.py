"""SQLite storage: the four tables of Appendix A.3 (DB-01 .. DB-05)."""
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

TS_FMT = "%Y-%m-%d %H:%M:%S.%f"   # all timestamps are UTC (DB-02)


def utcnow():
    return datetime.now(timezone.utc)


def to_db(dt):
    return dt.astimezone(timezone.utc).strftime(TS_FMT)


def from_db(text):
    return datetime.strptime(text, TS_FMT).replace(tzinfo=timezone.utc) if text else None


SCHEMA = """
CREATE TABLE IF NOT EXISTS Devices (
    device_id        TEXT PRIMARY KEY,
    device_type      TEXT,
    broker_username  TEXT,
    registered_at    TEXT NOT NULL,
    current_score    REAL NOT NULL DEFAULT 100,
    current_state    TEXT NOT NULL DEFAULT 'Trusted',
    current_acl      TEXT NOT NULL DEFAULT 'Full',
    state_entered_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS Telemetry (
    telemetry_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id     TEXT REFERENCES Devices(device_id),
    run_name      TEXT,
    topic         TEXT,
    sensor_value  REAL,
    msg_rate      REAL,
    payload_size  INTEGER,
    is_valid      INTEGER NOT NULL,
    anomaly_score REAL,
    is_anomalous  INTEGER NOT NULL DEFAULT 0,
    true_label    TEXT,
    received_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS State_Transitions (
    transition_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id      TEXT NOT NULL REFERENCES Devices(device_id),
    old_state      TEXT NOT NULL,
    new_state      TEXT NOT NULL,
    trigger_reason TEXT,
    trigger_label  TEXT,
    transitioned_at TEXT NOT NULL,
    acl_applied_at TEXT
);
CREATE TABLE IF NOT EXISTS Event_Log (
    log_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id     TEXT REFERENCES Devices(device_id),
    raw_client_id TEXT,
    raw_topic     TEXT,
    event_type    TEXT NOT NULL,
    details       TEXT,
    logged_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tel_dev ON Telemetry(device_id, telemetry_id);
CREATE INDEX IF NOT EXISTS idx_tel_time ON Telemetry(received_at);
CREATE INDEX IF NOT EXISTS idx_tr_dev ON State_Transitions(device_id, transition_id);
CREATE INDEX IF NOT EXISTS idx_log_time ON Event_Log(logged_at);
"""


class Database:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False,
                                    timeout=15, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(SCHEMA)

    def close(self):
        with self.lock:
            self.conn.close()

    @contextmanager
    def transaction(self):
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

    def _one(self, sql, params=()):
        with self.lock:
            row = self.conn.execute(sql, params).fetchone()
        return dict(row) if row else None

    def _all(self, sql, params=()):
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    # ---------------------------------------------------------------- devices
    def register_device(self, device_id, device_type, username, now=None):
        """FR-01: unique ID, trust score 100, state Trusted. Returns True if new."""
        now = to_db(now or utcnow())
        with self.lock:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO Devices(device_id, device_type, broker_username, registered_at,"
                " current_score, current_state, current_acl, state_entered_at)"
                " VALUES (?,?,?,?,100,'Trusted','Full',?)",
                (device_id, device_type, username, now, now))
            return cur.rowcount == 1

    def device_ids(self):
        return {r["device_id"] for r in self._all("SELECT device_id FROM Devices")}

    def get_device(self, device_id):
        return self._one("SELECT * FROM Devices WHERE device_id=?", (device_id,))

    def list_devices(self):
        return self._all("SELECT * FROM Devices ORDER BY device_id")

    # -------------------------------------------------------------- telemetry
    def insert_telemetry(self, device_id, run_name, topic, sensor_value, msg_rate,
                         payload_size, is_valid, anomaly_score, is_anomalous,
                         true_label, received_at):
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO Telemetry(device_id, run_name, topic, sensor_value, msg_rate, payload_size,"
                " is_valid, anomaly_score, is_anomalous, true_label, received_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (device_id, run_name, topic, sensor_value, msg_rate, payload_size,
                 1 if is_valid else 0, anomaly_score, 1 if is_anomalous else 0,
                 true_label, to_db(received_at)))
            return cur.lastrowid

    # ------------------------------------------------------ trust score/state
    def update_score(self, device_id, score):
        with self.lock:
            self.conn.execute("UPDATE Devices SET current_score=? WHERE device_id=?", (score, device_id))

    def apply_state_change(self, device_id, old_state, new_state, new_score,
                           reason, trigger_label, now):
        """FR-20 / DB-03: score + state + history row in ONE transaction."""
        with self.transaction():
            self.conn.execute(
                "UPDATE Devices SET current_score=?, current_state=?, state_entered_at=? WHERE device_id=?",
                (new_score, new_state, to_db(now), device_id))
            cur = self.conn.execute(
                "INSERT INTO State_Transitions(device_id, old_state, new_state, trigger_reason,"
                " trigger_label, transitioned_at) VALUES (?,?,?,?,?,?)",
                (device_id, old_state, new_state, reason, trigger_label, to_db(now)))
            return cur.lastrowid

    def mark_acl_applied(self, transition_id, device_id, profile, applied_at):
        with self.transaction():
            self.conn.execute("UPDATE State_Transitions SET acl_applied_at=? WHERE transition_id=?",
                              (to_db(applied_at), transition_id))
            self.conn.execute("UPDATE Devices SET current_acl=? WHERE device_id=?", (profile, device_id))

    def set_current_acl(self, device_id, profile):
        with self.lock:
            self.conn.execute("UPDATE Devices SET current_acl=? WHERE device_id=?", (profile, device_id))

    def latest_transition(self, device_id):
        return self._one("SELECT * FROM State_Transitions WHERE device_id=? ORDER BY transition_id DESC LIMIT 1",
                         (device_id,))

    # -------------------------------------------------------------- event log
    def log_event(self, event_type, device_id=None, raw_client_id=None, raw_topic=None,
                  details="", now=None):
        with self.lock:
            self.conn.execute(
                "INSERT INTO Event_Log(device_id, raw_client_id, raw_topic, event_type, details, logged_at)"
                " VALUES (?,?,?,?,?,?)",
                (device_id, raw_client_id, raw_topic, event_type, details, to_db(now or utcnow())))
