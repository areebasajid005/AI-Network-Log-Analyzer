import streamlit as st
import pandas as pd
import sys
import os
from src.database_manager import (
    create_tables,
    save_logs,
    save_alerts,
    get_logs,
    get_alerts
)
# Allow Python to find modules inside the src folder
sys.path.append(os.path.join(os.path.dirname(__file__), "src"))

from log_analyzer import analyze_logs
from detection_engine import detect_suspicious_activity

st.set_page_config(
    page_title="AI Network Log Analyzer",
    page_icon="🔐",
    layout="wide"
)

st.title("AI-Assisted Network Log Analyzer")
st.write("A simple dashboard for analyzing security logs.")

# Analyze logs
# Initialize database
create_tables()

# Analyze logs and detect alerts
records = analyze_logs()
alerts = detect_suspicious_activity(records)

# Save results into SQLite
save_logs(records)
save_alerts(alerts)

# Retrieve results from SQLite
stored_logs = get_logs()
stored_alerts = get_alerts()

# Summary

# Summary
st.header("Security Log Summary")

col1, col2, col3 = st.columns(3)

col1.metric("Total Log Entries", len(stored_logs))
col2.metric("Security Alerts", len(stored_alerts))
col3.metric(
    "High Severity Alerts",
    sum(1 for alert in stored_alerts if alert[2] == "High")
)

# Event statistics
st.subheader("Event Statistics")

event_counts = pd.Series(
    [record[1] for record in stored_logs]
).value_counts()

if not event_counts.empty:
    st.bar_chart(event_counts)

# Display security alerts
st.subheader("Detected Security Alerts")

if stored_alerts:
    alert_df = pd.DataFrame(
        stored_alerts,
        columns=["Alert Type", "IP Address", "Severity", "Description"]
    )
    st.dataframe(alert_df, use_container_width=True)
else:
    st.success("No suspicious activity detected.")

# Display log records
st.subheader("Analyzed Log Records")

if stored_logs:
    logs_df = pd.DataFrame(
        stored_logs,
        columns=["Timestamp", "Event", "IP Address", "Message"]
    )
    st.dataframe(logs_df, use_container_width=True)

st.info(
    "Note: Alerts are based on predefined detection rules. "
    "They require human review and do not prove malicious activity."
)
