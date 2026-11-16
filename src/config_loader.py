"""Reads and validates config.yaml  (SRS FR-27, NFR-09)."""
import json
import os
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
DEFAULT_CONFIG = ROOT / "config.yaml"
STATES = ("Trusted", "Restricted", "Quarantined", "Probation")
PROFILES = ("Full", "Restricted", "Minimal", "Deny-all")

# name: (minimum, maximum)
_PARAM_RULES = {
    "T1": (0, 100), "T2": (0, 100), "ANOMALY_THRESHOLD": (0, 1),
    "PENALTY_BASE": (0, 1000), "RECOVERY_STEP": (0, 100),
    "QUARANTINE_TIME": (1, 10_000_000), "PROBATION_TIME": (1, 10_000_000),
    "REFRESH_INTERVAL": (0.5, 3600), "MAX_MSG_RATE": (1, 10_000),
}
_SECTIONS = ("broker", "database", "detector", "logging", "validation",
             "simulator", "acl_profiles", "state_profiles")


class ConfigError(Exception):
    """Raised when config.yaml is missing or has invalid values."""


class Config:
    def __init__(self, raw, path):
        self.raw = raw
        self.path = path
        for name, value in raw["parameters"].items():
            setattr(self, name, value)
        for section in _SECTIONS:
            setattr(self, section, raw[section])

    def resolve(self, relative):
        p = Path(relative)
        return p if p.is_absolute() else ROOT / p

    @property
    def db_path(self):
        return self.resolve(self.database["path"])

    @property
    def model_path(self):
        return self.resolve(self.detector["model_path"])

    @property
    def log_path(self):
        return self.resolve(self.broker["log_file"])

    @property
    def control_path(self):
        return DATA_DIR / "sim_control.json"

    @property
    def heartbeat_path(self):
        return DATA_DIR / "pipeline.heartbeat"

    def profile_for_state(self, state):
        return self.state_profiles[state]


def _validate(raw):
    for section in ("parameters",) + _SECTIONS:
        if section not in raw or raw[section] is None:
            raise ConfigError(f"Section '{section}' is missing in config.yaml")
    params = raw["parameters"]
    for name, (low, high) in _PARAM_RULES.items():
        if name not in params:
            raise ConfigError(f"Parameter {name} is missing in config.yaml")
        value = params[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ConfigError(f"Parameter {name} must be a number, got {value!r}")
        if not (low <= value <= high):
            raise ConfigError(f"Parameter {name}={value} must be between {low} and {high}")
    if not params["T2"] < params["T1"]:
        raise ConfigError(f"Invalid thresholds: T2 ({params['T2']}) must be smaller than T1 ({params['T1']})")
    for state in STATES:
        prof = raw["state_profiles"].get(state)
        if prof not in raw["acl_profiles"]:
            raise ConfigError(f"state_profiles: state '{state}' points to unknown ACL profile {prof!r}")
    for prof in PROFILES:
        rules = raw["acl_profiles"].get(prof)
        if rules is None or "publish" not in rules or "subscribe" not in rules:
            raise ConfigError(f"acl_profiles: profile '{prof}' needs 'publish' and 'subscribe' lists")
    sim = raw["simulator"]
    if not 1 <= sim["max_devices"] <= 99:
        raise ConfigError("simulator.max_devices must be between 1 and 99")
    if sim["flood_rate"] > params["MAX_MSG_RATE"]:
        raise ConfigError(f"simulator.flood_rate ({sim['flood_rate']}) must not exceed MAX_MSG_RATE ({params['MAX_MSG_RATE']})")


def load_config(path=None):
    path = Path(path or os.environ.get("ZTX_CONFIG") or DEFAULT_CONFIG)
    if not path.exists():
        raise ConfigError(f"Configuration file not found: {path}")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"config.yaml is not valid YAML: {exc}")
    if not isinstance(raw, dict):
        raise ConfigError("config.yaml is empty or not a mapping")
    _validate(raw)
    return Config(raw, path)


def secrets_path():
    return DATA_DIR / "secrets.json"


def load_secrets():
    p = secrets_path()
    if not p.exists():
        raise ConfigError("data/secrets.json not found. Run:  python scripts/init_project.py")
    return json.loads(p.read_text(encoding="utf-8"))


def save_secrets(secrets):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    secrets_path().write_text(json.dumps(secrets, indent=2), encoding="utf-8")


def device_ids(cfg):
    return [f"dev{i:02d}" for i in range(1, cfg.simulator["max_devices"] + 1)]
