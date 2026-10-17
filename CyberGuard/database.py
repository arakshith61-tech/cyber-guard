import sqlite3
from pathlib import Path

DATABASE_PATH = Path(__file__).parent / "cyberguard.db"


def get_connection():
    return sqlite3.connect(DATABASE_PATH)


def initialize_database():
    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            file_path TEXT,
            risk_level TEXT,
            message TEXT
        )
    """)

    connection.commit()
    connection.close()


def add_event(
    timestamp,
    event_type,
    file_path="",
    risk_level="LOW",
    message=""
):
    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO security_events
        (timestamp, event_type, file_path, risk_level, message)
        VALUES (?, ?, ?, ?, ?)
    """, (
        timestamp,
        event_type,
        file_path,
        risk_level,
        message
    ))

    connection.commit()
    connection.close()


def get_recent_events(limit=50):
    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            timestamp,
            event_type,
            file_path,
            risk_level,
            message
        FROM security_events
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))

    events = cursor.fetchall()

    connection.close()

    return events


if __name__ == "__main__":
    initialize_database()
    print(f"Database ready: {DATABASE_PATH}")