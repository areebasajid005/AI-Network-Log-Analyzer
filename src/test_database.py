
from log_analyzer import analyze_logs
from detection_engine import detect_suspicious_activity

from database_manager import (
    create_tables,
    save_logs,
    save_alerts,
    get_logs,
    get_alerts
)

print("Starting database integration test...")

# Read and analyze security logs
records = analyze_logs()

# Detect suspicious activity
alerts = detect_suspicious_activity(records)

# Create database tables
create_tables()

# Save logs and alerts
save_logs(records)
save_alerts(alerts)

# Retrieve stored information
stored_logs = get_logs()
stored_alerts = get_alerts()

print("\n===== DATABASE RESULTS =====")
print("Total logs stored:", len(stored_logs))
print("Total alerts stored:", len(stored_alerts))

print("\nDatabase integration test completed.")
