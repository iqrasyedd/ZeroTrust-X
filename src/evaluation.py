"""Detection and response metrics (FR-26, UR-10).

All numbers are computed from the database tables when needed (Appendix A.3).
"""
import sqlite3

import pandas as pd

from src.database import TS_FMT


def _read(db_path, sql, params=()):
    con = sqlite3.connect(str(db_path), timeout=10)
    try:
        return pd.read_sql_query(sql, con, params=params)
    finally:
        con.close()


def _ts(series):
    return pd.to_datetime(series, format=TS_FMT, errors="coerce")


def detection_metrics(db_path, since=None):
    """Accuracy / precision / recall / F1 over VALID messages (ground truth vs. Isolation Forest)."""
    sql = "SELECT true_label, is_anomalous FROM Telemetry WHERE is_valid=1"
    params = ()
    if since:
        sql += " AND received_at >= ?"
        params = (since,)
    df = _read(db_path, sql, params)
    if df.empty:
        return None
    actual = df["true_label"] != "normal"
    pred = df["is_anomalous"] == 1
    tp, fp = int((actual & pred).sum()), int((~actual & pred).sum())
    tn, fn = int((~actual & ~pred).sum()), int((actual & ~pred).sum())
    div = lambda a, b: a / b if b else 0.0
    precision, recall = div(tp, tp + fp), div(tp, tp + fn)
    return {"total": len(df), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "accuracy": div(tp + tn, len(df)), "precision": precision, "recall": recall,
            "f1": div(2 * precision * recall, precision + recall)}


def response_metrics(db_path, since=None):
    """False quarantine rate, quarantine time, recovery time, re-quarantine success."""
    sql = "SELECT * FROM State_Transitions"
    params = ()
    if since:
        sql += " WHERE transitioned_at >= ?"
        params = (since,)
    tr = _read(db_path, sql + " ORDER BY device_id, transition_id", params)
    out = {"quarantines": 0, "false_quarantine_rate": None, "avg_quarantine_time": None,
           "avg_recovery_time": None, "recoveries": 0, "relapse_episodes": 0,
           "requarantine_success": None}
    if tr.empty:
        return out
    tr["t"] = _ts(tr["transitioned_at"])
    tr["t_acl"] = _ts(tr["acl_applied_at"])

    q = tr[tr["new_state"] == "Quarantined"]
    out["quarantines"] = len(q)
    if len(q):
        out["false_quarantine_rate"] = float((q["trigger_label"] == "normal").mean())
        delays = (q["t_acl"] - q["t"]).dt.total_seconds().dropna()
        if len(delays):
            out["avg_quarantine_time"] = float(delays.mean())

    recoveries, start = [], {}
    probation_start = {}
    episodes = []       # (device, entered_probation, left_probation, new_state, trigger_label)
    for r in tr.itertuples():
        if r.new_state == "Quarantined" and r.old_state != "Probation":
            start[r.device_id] = r.t
        if r.new_state == "Trusted" and r.old_state == "Probation" and r.device_id in start:
            recoveries.append((r.t - start.pop(r.device_id)).total_seconds())
        if r.new_state == "Probation":
            probation_start[r.device_id] = r.t
        if r.old_state == "Probation" and r.device_id in probation_start:
            episodes.append((r.device_id, probation_start.pop(r.device_id), r.t, r.new_state, r.trigger_label))
    out["recoveries"] = len(recoveries)
    if recoveries:
        out["avg_recovery_time"] = sum(recoveries) / len(recoveries)

    # Re-quarantine success: of the probation periods in which the device REALLY misbehaved
    # (ground truth), how many ended with the device back in Quarantined?
    if episodes:
        tel = _read(db_path, "SELECT device_id, true_label, received_at FROM Telemetry "
                             "WHERE is_valid=1 AND true_label != 'normal'")
        tel["t"] = _ts(tel["received_at"])
        misbehaved = relapsed = 0
        for dev, t0, t1, new_state, label in episodes:
            bad = ((tel["device_id"] == dev) & (tel["t"] >= t0) & (tel["t"] <= t1)).any()
            bad = bad or (new_state == "Quarantined" and label not in (None, "normal"))
            if bad:
                misbehaved += 1
                relapsed += new_state == "Quarantined"
        out["relapse_episodes"] = misbehaved
        out["requarantine_success"] = (relapsed / misbehaved) if misbehaved else None
    return out
