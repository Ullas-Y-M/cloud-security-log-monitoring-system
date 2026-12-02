import os
import sqlite3
from pathlib import Path


PROJECT_FOLDER = Path(__file__).resolve().parent

DATABASE_FILE = Path(
    os.environ.get(
        "MONITOR_DB",
        PROJECT_FOLDER / "instance" / "monitor.db",
    )
)


def connect_database():
    DATABASE_FILE.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    connection = sqlite3.connect(DATABASE_FILE)
    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():
    with connect_database() as database:
        database.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                user TEXT,
                source_ip TEXT,
                region TEXT,
                details TEXT
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL
            );
            """
        )


def get_recent_events(limit=200):
    with connect_database() as database:
        rows = database.execute(
            """
            SELECT *
            FROM events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [dict(row) for row in rows]


def insert_event(event):
    with connect_database() as database:
        cursor = database.execute(
            """
            INSERT INTO events
            (timestamp, event_type, user, source_ip, region, details)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                event["timestamp"],
                event["event_type"],
                event["user"],
                event["source_ip"],
                event["region"],
                event["details"],
            ),
        )

        return cursor.lastrowid


def insert_alert(event_id, alert, created_at):
    with connect_database() as database:
        database.execute(
            """
            INSERT INTO alerts
            (event_id, created_at, severity, title, description)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                event_id,
                created_at,
                alert["severity"],
                alert["title"],
                alert["description"],
            ),
        )


def get_events(limit=100):
    with connect_database() as database:
        rows = database.execute(
            """
            SELECT *
            FROM events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [dict(row) for row in rows]


def get_alerts(limit=100):
    with connect_database() as database:
        rows = database.execute(
            """
            SELECT *
            FROM alerts
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [dict(row) for row in rows]


def get_statistics():
    with connect_database() as database:
        total_events = database.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        total_alerts = database.execute(
            "SELECT COUNT(*) FROM alerts"
        ).fetchone()[0]

        high_alerts = database.execute(
            """
            SELECT COUNT(*)
            FROM alerts
            WHERE severity IN ('high', 'critical')
            """
        ).fetchone()[0]

    return {
        "events": total_events,
        "alerts": total_alerts,
        "high_alerts": high_alerts,
    }