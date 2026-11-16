"""Trust score + four-state machine + timers (FR-12 .. FR-20, SEC-02, SEC-05, SEC-06).

This module never talks to MQTT directly. The ACL is applied through the
`acl_apply(device_id, profile) -> bool` function given at construction, so the
logic can be tested without a broker (NFR-11).
"""
import time

from src.database import from_db, utcnow

TRUSTED, RESTRICTED, QUARANTINED, PROBATION = "Trusted", "Restricted", "Quarantined", "Probation"


class TrustManager:
    def __init__(self, cfg, db, acl_apply):
        self.cfg, self.db, self.acl_apply = cfg, db, acl_apply
        self.deny_profile = cfg.profile_for_state(QUARANTINED)
        self.acl_ms = 0.0     # time spent talking to the broker (counts for NFR-02, not NFR-01)

    # ------------------------------------------------------------- inputs
    def handle_message(self, device_id, anomalous, anomaly_score, true_label, now=None):
        """A VALID message was scored (FR-12, FR-13)."""
        now = now or utcnow()
        dev = self.db.get_device(device_id)
        if dev is None or dev["current_state"] == QUARANTINED:
            return                                   # nothing changes while quarantined
        if anomalous:
            self._anomaly(dev, anomaly_score, true_label, now, "anomaly")
        else:
            self._normal(dev, now)

    def handle_blocked_action(self, device_id, observed_at=None, label="unauthorized", now=None):
        """The broker blocked a publish/subscribe: anomaly with score 1.0 (FR-14)."""
        now = now or utcnow()
        dev = self.db.get_device(device_id)
        if dev is None or dev["current_state"] == QUARANTINED:
            return
        last = self.db.latest_transition(device_id)
        if observed_at and last and last["acl_applied_at"]:
            grace = self.cfg.broker["acl_grace_seconds"]
            if (observed_at - from_db(last["acl_applied_at"])).total_seconds() < grace:
                return          # belongs to the previous ACL, not to the current state
        self._anomaly(dev, 1.0, label, now, "blocked action")

    def restrict_on_failure(self, device_id, reason, now=None):
        """SEC-05: if the model fails, move the device to a restrictive state."""
        now = now or utcnow()
        dev = self.db.get_device(device_id)
        if dev and dev["current_state"] == TRUSTED:
            self._transition(dev, RESTRICTED, dev["current_score"], f"fail-safe: {reason}", None, now)

    def tick(self, now=None):
        """Run the quarantine / probation timers (FR-17, FR-18). Call about once per second."""
        now = now or utcnow()
        for dev in self.db.list_devices():
            elapsed = (now - from_db(dev["state_entered_at"])).total_seconds()
            if dev["current_state"] == QUARANTINED and elapsed >= self.cfg.QUARANTINE_TIME:
                self._set_score_event(dev, self.cfg.T1, "timer expired", now)
                self._transition(dev, PROBATION, float(self.cfg.T1), "timer expired", None, now)
            elif dev["current_state"] == PROBATION and elapsed >= self.cfg.PROBATION_TIME:
                self._set_score_event(dev, 100.0, "probation clean", now)
                self._transition(dev, TRUSTED, 100.0, "probation completed without anomaly", None, now)

    def reconcile_acls(self):
        """At start-up make the broker match the saved states (NFR-05)."""
        count = 0
        for dev in self.db.list_devices():
            profile = self.cfg.profile_for_state(dev["current_state"])
            if self._apply(dev["device_id"], profile):
                self.db.set_current_acl(dev["device_id"], profile)
                count += 1
            else:
                self.db.log_event("error", dev["device_id"], None, None,
                                  f"could not apply ACL profile {profile} at start-up")
        return count

    # ------------------------------------------------------------ internals
    def _anomaly(self, dev, severity, label, now, kind):
        cfg, state, score = self.cfg, dev["current_state"], dev["current_score"]
        new_score = max(0.0, score - cfg.PENALTY_BASE * severity)
        if state == PROBATION:                         # FR-19: relapse
            new_score = min(new_score, cfg.T2 - 1)     # keep score consistent with Quarantined
            self._set_score_event(dev, new_score, f"{kind} in probation", now)
            self._transition(dev, QUARANTINED, new_score, f"{kind} in probation", label, now)
            return
        self._set_score_event(dev, new_score, kind, now)
        if new_score < cfg.T2:                         # FR-15
            self._transition(dev, QUARANTINED, new_score, "score < T2", label, now)
        elif new_score < cfg.T1 and state == TRUSTED:
            self._transition(dev, RESTRICTED, new_score, "score < T1", label, now)
        else:
            self.db.update_score(dev["device_id"], new_score)

    def _normal(self, dev, now):
        cfg, state, score = self.cfg, dev["current_state"], dev["current_score"]
        if state not in (TRUSTED, RESTRICTED):
            return                                     # FR-13: only Trusted/Restricted recover
        new_score = min(100.0, score + cfg.RECOVERY_STEP)
        if new_score == score:
            return
        if cfg.logging["log_score_increases"]:
            self._set_score_event(dev, new_score, "normal message", now)
        if state == RESTRICTED and new_score >= cfg.T1:    # FR-16
            self._transition(dev, TRUSTED, new_score, "score >= T1", None, now)
        else:
            self.db.update_score(dev["device_id"], new_score)

    def _set_score_event(self, dev, new_score, reason, now):
        self.db.log_event("score_change", dev["device_id"], None, None,
                          f"score {dev['current_score']:.1f} -> {new_score:.1f} ({reason})", now)

    def _transition(self, dev, new_state, new_score, reason, label, now):
        device_id = dev["device_id"]
        tid = self.db.apply_state_change(device_id, dev["current_state"], new_state,
                                         new_score, reason, label, now)
        profile = self.cfg.profile_for_state(new_state)
        if self._apply(device_id, profile):
            self.db.mark_acl_applied(tid, device_id, profile, utcnow())
            self.db.log_event("acl_change", device_id, None, None,
                              f"{dev['current_state']} -> {new_state}: ACL profile {profile} applied", utcnow())
        else:
            # SEC-05 fail safe: never leave a device with more access than intended
            self.db.log_event("error", device_id, None, None,
                              f"ACL update to {profile} FAILED; trying {self.deny_profile}", utcnow())
            if self._apply(device_id, self.deny_profile):
                self.db.mark_acl_applied(tid, device_id, self.deny_profile, utcnow())
            else:
                self.db.log_event("error", device_id, None, None,
                                  "fail-safe Deny-all could not be applied either", utcnow())

    def _apply(self, device_id, profile):
        t0 = time.perf_counter()
        try:
            return bool(self.acl_apply(device_id, profile))
        except Exception as exc:        # never crash the pipeline (NFR-06)
            self.db.log_event("error", device_id, None, None, f"ACL error: {exc}")
            return False
        finally:
            self.acl_ms += (time.perf_counter() - t0) * 1000
