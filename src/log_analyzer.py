import re
import os
from collections import Counter

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_FILE = os.path.join(BASE_DIR, "data", "sample_security.log")


def analyze_logs():

    total_entries = 0
    events = Counter()
    ip_addresses = Counter()
    failed_logins = Counter()
    records = []

    try:
        with open(LOG_FILE, "r") as file:

            for line in file:

                line = line.strip()

                if not line:
                    continue

                timestamp_match = re.match(
                    r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", line
                )

                event_match = re.search(
                    r"\b(INFO|WARNING|ERROR)\b", line
                )

                ip_match = re.search(
                    r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line
                )

                if not timestamp_match or not event_match:
                    print("Skipped invalid log entry:", line)
                    continue

                timestamp = timestamp_match.group(1)
                event_type = event_match.group(1)
                ip = ip_match.group() if ip_match else "N/A"

                total_entries += 1
                events[event_type] += 1

                if ip != "N/A":
                    ip_addresses[ip] += 1

                if "Failed login" in line and ip != "N/A":
                    failed_logins[ip] += 1

                records.append({
                    "timestamp": timestamp,
                    "event": event_type,
                    "ip_address": ip,
                    "message": line
                })

        print("\n===== SECURITY LOG ANALYSIS =====")
        print("\nTotal valid log entries:", total_entries)

        print("\nEvents by type:")
        for event, count in events.items():
            print(event, ":", count)

        print("\nIP addresses found:")
        for ip, count in ip_addresses.items():
            print(ip, ":", count)

        print("\nFailed logins by IP:")
        for ip, count in failed_logins.items():
            print(ip, ":", count)

        print("\nStructured records created:", len(records))

        return records

    except FileNotFoundError:
        print("Error: Security log file was not found.")

    except PermissionError:
        print("Error: Permission denied while reading the log file.")

    except Exception as error:
        print("Unexpected error:", error)

    return []


if __name__ == "__main__":
    analyze_logs()