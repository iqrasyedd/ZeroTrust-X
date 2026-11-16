"""Run:  python -m unittest discover tests -v      (no broker needed)"""
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import yaml  # noqa: E402

from src.config_loader import DEFAULT_CONFIG, Config, ConfigError, _validate  # noqa: E402
from src.database import Database, utcnow  # noqa: E402
from src.trust_manager import TrustManager  # noqa: E402
from src.validator import validate_message  # noqa: E402


def make_cfg():
    raw = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8"))
    _validate(raw)
    return Config(raw, DEFAULT_CONFIG)


class ConfigTests(unittest.TestCase):
    def test_t2_must_be_below_t1(self):                       # FR-27
        raw = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8"))
        raw["parameters"]["T2"] = raw["parameters"]["T1"]
        with self.assertRaises(ConfigError):
            _validate(raw)

    def test_default_config_is_valid(self):
        make_cfg()


class ValidatorTests(unittest.TestCase):
    limits = make_cfg().validation
    good = (b'{"device_id":"dev01","timestamp":"2026-01-01T00:00:00+00:00","sensor_value":22.1,'
            b'"msg_rate":1.0,"payload_size":150,"true_label":"normal"}')
    topic = "zerotrustx/devices/dev01/telemetry"

    def check(self, topic, payload):
        return validate_message(topic, payload, {"dev01", "dev02"}, self.limits)

    def test_valid(self):
        self.assertTrue(self.check(self.topic, self.good).ok)

    def test_bad_json(self):
        self.assertFalse(self.check(self.topic, b"{oops").ok)

    def test_missing_field(self):
        self.assertFalse(self.check(self.topic, self.good.replace(b'"sensor_value":22.1,', b"")).ok)

    def test_forged_device_id(self):
        self.assertFalse(self.check("zerotrustx/devices/dev02/telemetry", self.good).ok)

    def test_unknown_device_only_logged(self):
        r = self.check("zerotrustx/devices/ghost/telemetry", self.good)
        self.assertFalse(r.ok)
        self.assertTrue(r.unknown_device)

    def test_out_of_range(self):
        self.assertFalse(self.check(self.topic, self.good.replace(b"22.1", b"99999")).ok)


class TrustTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.tmp.name) / "t.db")
        self.db.register_device("dev01", "temperature_sensor", "dev01")
        self.cfg = make_cfg()
        self.applied = []
        self.tm = TrustManager(self.cfg, self.db, lambda d, p: self.applied.append((d, p)) or True)
        self.now = utcnow()

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def state(self):
        d = self.db.get_device("dev01")
        return d["current_state"], d["current_score"]

    def hit(self, n=1):
        for _ in range(n):
            self.tm.handle_message("dev01", True, 1.0, "flooding", self.now)

    def test_start_trusted_100(self):                         # FR-01
        self.assertEqual(self.state(), ("Trusted", 100))

    def test_restricted_then_quarantined(self):               # FR-15
        self.hit(2)                                           # 100 -> 60 (< T1)
        self.assertEqual(self.state()[0], "Restricted")
        self.hit(2)                                           # 60 -> 20 (< T2)
        self.assertEqual(self.state()[0], "Quarantined")
        self.assertEqual(self.applied[-1], ("dev01", "Deny-all"))   # FR-22

    def test_restricted_recovers_to_trusted(self):            # FR-13, FR-16
        self.hit(2)
        for _ in range(12):
            self.tm.handle_message("dev01", False, 0.3, "normal", self.now)
        self.assertEqual(self.state()[0], "Trusted")

    def test_full_recovery_cycle(self):                       # FR-17, FR-18
        self.hit(4)
        later = self.now + timedelta(seconds=self.cfg.QUARANTINE_TIME + 1)
        self.tm.tick(later)
        self.assertEqual(self.state(), ("Probation", self.cfg.T1))
        self.assertEqual(self.applied[-1][1], "Minimal")
        self.tm.tick(later + timedelta(seconds=self.cfg.PROBATION_TIME + 1))
        self.assertEqual(self.state(), ("Trusted", 100))
        self.assertEqual(self.applied[-1][1], "Full")

    def test_relapse_in_probation(self):                      # FR-19
        self.hit(4)
        later = self.now + timedelta(seconds=self.cfg.QUARANTINE_TIME + 1)
        self.tm.tick(later)
        self.tm.handle_blocked_action("dev01", now=later)
        self.assertEqual(self.state()[0], "Quarantined")

    def test_no_recovery_while_quarantined(self):
        self.hit(4)
        score = self.state()[1]
        self.tm.handle_message("dev01", False, 0.2, "normal", self.now)
        self.assertEqual(self.state()[1], score)

    def test_acl_failure_falls_back_to_deny_all(self):        # SEC-05
        calls = []

        def flaky(dev, profile):
            calls.append(profile)
            return profile == "Deny-all"
        tm = TrustManager(self.cfg, self.db, flaky)
        for _ in range(2):
            tm.handle_message("dev01", True, 1.0, "flooding", self.now)
        self.assertIn("Deny-all", calls)
        self.assertEqual(self.db.get_device("dev01")["current_acl"], "Deny-all")

    def test_transition_is_stored(self):                      # FR-20
        self.hit(2)
        row = self.db.latest_transition("dev01")
        self.assertEqual((row["old_state"], row["new_state"]), ("Trusted", "Restricted"))


if __name__ == "__main__":
    unittest.main()
