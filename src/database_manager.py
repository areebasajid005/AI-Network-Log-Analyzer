
import sqlite3
import os


# Find the main project folder
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Database file location
DB_PATH = os.path.join(BASE_DIR, "database", "security_logs.db")


def create_tables():
    """Create database tables if they do not exist."""

    try:
        connection = sqlite3.connect(DB_PATH)
        cursor = connection.cursor()

        # Table for security logs
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                event TEXT,
                ip_address TEXT,
                message TEXT
            )
        """)

        # Table for detected alerts
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_type TEXT,
                ip_address TEXT,
                severity TEXT,
                description TEXT
            )
        """)

        connection.commit()
        connection.close()

        print("Database tables created successfully.")

    except sqlite3.Error as error:
        print("Database error:", error)


def save_logs(records):
    """Save analyzed log records into SQLite."""

    try:
        connection = sqlite3.connect(DB_PATH)
        cursor = connection.cursor()

        cursor.execute("DELETE FROM security_logs")

        for record in records:
            cursor.execute("""
                INSERT INTO security_logs
                (timestamp, event, ip_address, message)
                VALUES (?, ?, ?, ?)
            """, (
                record.get("timestamp"),
                record.get("event"),
                record.get("ip_address"),
                record.get("message")
            ))

        connection.commit()
        connection.close()

        print("Security logs saved successfully.")

    except sqlite3.Error as error:
        print("Error saving logs:", error)


def save_alerts(alerts):
    """Save detected security alerts into SQLite."""

    try:
        connection = sqlite3.connect(DB_PATH)
        cursor = connection.cursor()

        cursor.execute("DELETE FROM security_alerts")

        for alert in alerts:
            cursor.execute("""
                INSERT INTO security_alerts
                (alert_type, ip_address, severity, description)
                VALUES (?, ?, ?, ?)
            """, (
                alert.get("type"),
                alert.get("ip"),
                alert.get("severity"),
                alert.get("description")
            ))

        connection.commit()
        connection.close()

        print("Security alerts saved successfully.")

    except sqlite3.Error as error:
        print("Error saving alerts:", error)


def get_logs():
    """Retrieve saved security logs."""

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT timestamp, event, ip_address, message
        FROM security_logs
    """)

    records = cursor.fetchall()
    connection.close()

    return records


def get_alerts():
    """Retrieve saved security alerts."""

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT alert_type, ip_address, severity, description
        FROM security_alerts
    """)

    alerts = cursor.fetchall()
    connection.close()

    return alerts