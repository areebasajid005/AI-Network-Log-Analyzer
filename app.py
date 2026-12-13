import streamlit as st
import pandas as pd
import sys
import os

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
records = analyze_logs()
alerts = detect_suspicious_activity(records)

# Summary
st.header("Security Log Summary")

col1, col2, col3 = st.columns(3)

col1.metric("Total Log Entries", len(records))
col2.metric("Security Alerts", len(alerts))
col3.metric(
    "High Severity Alerts",
    sum(1 for alert in alerts if alert["severity"] == "High")
)

# Event statistics
st.subheader("Event Statistics")

event_counts = pd.Series(
    [record["event"] for record in records]
).value_counts()

if not event_counts.empty:
    st.bar_chart(event_counts)

# Display security alerts
st.subheader("Detected Security Alerts")

if alerts:
    alert_df = pd.DataFrame(alerts)
    st.dataframe(alert_df, use_container_width=True)
else:
    st.success("No suspicious activity detected.")

# Display log records
st.subheader("Analyzed Log Records")

if records:
    st.dataframe(pd.DataFrame(records), use_container_width=True)

st.info(
    "Note: Alerts are based on predefined detection rules. "
    "They require human review and do not prove malicious activity."
)