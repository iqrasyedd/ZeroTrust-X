"""History (UC-08, FR-25): state transitions, anomalies and event log, filterable, CSV export."""
import streamlit as st

import common
import ui


def render():
    ui.hero("Event History", "Review device state transitions and recorded security events")
    ids = common.query_df("SELECT device_id FROM Devices ORDER BY device_id")["device_id"].tolist()
    c1, c2 = st.columns([2, 1])
    device = c1.selectbox("Device", ["All devices"] + ids)
    limit = c2.slider("Newest N rows", 50, 2000, 300, step=50)
    flt = "" if device == "All devices" else " AND device_id = ?"
    params = () if device == "All devices" else (device,)

    tab1, tab2, tab3 = st.tabs(["State transitions", "Anomalies", "Event log"])
    with tab1:
        df = common.query_df(
            "SELECT device_id AS Device, transitioned_at AS \"Time (UTC)\", old_state AS \"Old state\","
            " new_state AS \"New state\", trigger_reason AS Reason, trigger_label AS \"Trigger label\","
            " acl_applied_at AS \"ACL applied (UTC)\" FROM State_Transitions WHERE 1=1" + flt +
            f" ORDER BY transition_id DESC LIMIT {int(limit)}", params)
        st.dataframe(df, hide_index=True)
        st.download_button("⬇ Export CSV", common.csv_bytes(df), "state_transitions.csv", "text/csv", key="csv1")
    with tab2:
        df = common.query_df(
            "SELECT device_id AS Device, received_at AS \"Time (UTC)\", ROUND(anomaly_score, 3) AS \"Anomaly score\","
            " sensor_value AS Value, msg_rate AS Rate, payload_size AS Size, true_label AS \"True label\","
            " CASE WHEN is_valid = 0 THEN 'rejected' ELSE 'anomalous' END AS Result"
            " FROM Telemetry WHERE (is_anomalous = 1 OR is_valid = 0)" + flt +
            f" ORDER BY telemetry_id DESC LIMIT {int(limit)}", params)
        st.dataframe(df, hide_index=True)
        st.download_button("⬇ Export CSV", common.csv_bytes(df), "anomalies.csv", "text/csv", key="csv2")
    with tab3:
        kinds = st.multiselect("Event types",
                               ["blocked action", "rejected message", "score_change", "acl_change", "error"],
                               default=["blocked action", "rejected message", "error"])
        if kinds:
            marks = ",".join("?" * len(kinds))
            df = common.query_df(
                "SELECT logged_at AS \"Time (UTC)\", event_type AS Type, device_id AS Device,"
                " raw_client_id AS \"Client ID\", raw_topic AS Topic, details AS Details FROM Event_Log"
                f" WHERE event_type IN ({marks})" + flt + f" ORDER BY log_id DESC LIMIT {int(limit)}",
                tuple(kinds) + params)
            st.dataframe(df, hide_index=True)
            st.download_button("⬇ Export CSV", common.csv_bytes(df), "event_log.csv", "text/csv", key="csv3")
        else:
            st.info("Choose at least one event type.")
