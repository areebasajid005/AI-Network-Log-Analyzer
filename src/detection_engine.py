from collections import Counter
from log_analyzer import analyze_logs


def detect_suspicious_activity(records):

    alerts = []

    failed_logins = Counter()

    for record in records:

        message = record["message"]
        ip = record["ip_address"]

        # Count failed login attempts
        if "Failed login" in message and ip != "N/A":
            failed_logins[ip] += 1

        # Detect unusual outbound connections
        if "Unusual outbound connection" in message:
            alerts.append({
                "type": "Unusual Network Activity",
                "ip": ip,
                "severity": "Medium",
                "description": message
            })

    # Detect repeated failed logins
    for ip, count in failed_logins.items():

        if count >= 3:

            alerts.append({
                "type": "Repeated Failed Logins",
                "ip": ip,
                "severity": "High",
                "description": str(count) +
                " failed login attempts detected."
            })

    print("\n===== SECURITY ALERTS =====")

    if alerts:

        for alert in alerts:
            print("\nAlert Type:", alert["type"])
            print("IP Address:", alert["ip"])
            print("Severity:", alert["severity"])
            print("Description:", alert["description"])

    else:
        print("No suspicious activities detected.")

    print("\nTotal security alerts:", len(alerts))

    return alerts


if __name__ == "__main__":

    records = analyze_logs()

    if records:
        detect_suspicious_activity(records)