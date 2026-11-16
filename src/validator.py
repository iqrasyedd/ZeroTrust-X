"""Message validation (FR-07, FR-08, FR-09, SEC-01, C-6)."""
import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime

TOPIC_RE = re.compile(r"^zerotrustx/devices/([A-Za-z0-9_\-]+)/telemetry$")
REQUIRED = {
    "device_id": str,
    "timestamp": str,
    "sensor_value": (int, float),
    "msg_rate": (int, float),
    "payload_size": (int, float),
    "true_label": str,
}


@dataclass
class ValidationResult:
    ok: bool
    reason: str = ""
    data: dict = field(default_factory=dict)
    topic_device_id: str = ""      # device ID found in the topic (may be unknown)
    unknown_device: bool = False   # True -> only the event log gets this message (FR-09, DB-05)


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def validate_message(topic, payload, registered_ids, limits):
    """Check topic, JSON, required fields, types, ranges and device identity."""
    m = TOPIC_RE.match(topic or "")
    if not m:
        return ValidationResult(False, f"unexpected topic '{topic}'", unknown_device=True)
    topic_dev = m.group(1)
    if topic_dev not in registered_ids:
        return ValidationResult(False, f"unregistered device '{topic_dev}'",
                                topic_device_id=topic_dev, unknown_device=True)

    def bad(reason, data=None):
        return ValidationResult(False, reason, data or {}, topic_device_id=topic_dev)

    if len(payload) > limits["max_raw_bytes"]:
        return bad(f"payload too large ({len(payload)} bytes)")
    try:
        data = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return bad("payload is not valid JSON")
    if not isinstance(data, dict):
        return bad("JSON payload is not an object")
    for name, types in REQUIRED.items():
        if name not in data:
            return bad(f"missing field '{name}'", data)
        if isinstance(data[name], bool) or not isinstance(data[name], types):
            return bad(f"field '{name}' has the wrong type", data)
    for name in ("sensor_value", "msg_rate", "payload_size"):
        if not _is_number(data[name]):
            return bad(f"field '{name}' is not a finite number", data)
    try:
        datetime.fromisoformat(data["timestamp"].replace("Z", "+00:00"))
    except ValueError:
        return bad("timestamp is not ISO-8601", data)
    if data["device_id"] != topic_dev:
        return bad(f"forged device_id '{data['device_id']}' on topic of '{topic_dev}'", data)
    ranges = (("sensor_value", limits["sensor_min"], limits["sensor_max"]),
              ("msg_rate", limits["rate_min"], limits["rate_max"]),
              ("payload_size", limits["size_min"], limits["size_max"]))
    for name, low, high in ranges:
        if not low <= data[name] <= high:
            return bad(f"field '{name}'={data[name]} outside allowed range [{low}, {high}]", data)
    return ValidationResult(True, "", data, topic_device_id=topic_dev)
