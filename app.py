import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, render_template, request

from detector import detect_alerts


PROJECT_FOLDER = Path(__file__).resolve().parent
DATABASE_FILE = PROJECT_FOLDER / "instance" / "monitor.db"

app = Flask(__name__)


def connect_database():
    DATABASE_FILE.parent.mkdir(parents=True, exist_ok=True)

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


def save_event(event_data):
    if not event_data.get("timestamp"):
        raise ValueError("timestamp is required")

    if not event_data.get("event_type"):
        raise ValueError("event_type is required")

    try:
        datetime.fromisoformat(
            event_data["timestamp"].replace("Z", "+00:00")
        )
    except (ValueError, AttributeError):
        raise ValueError(
            "timestamp must use ISO 8601 format"
        )

    normalized_event = {
        "timestamp": event_data["timestamp"],
        "event_type": str(event_data["event_type"])[:100],
        "user": str(event_data.get("user", ""))[:200],
        "source_ip": str(event_data.get("source_ip", ""))[:100],
        "region": str(event_data.get("region", ""))[:100],
        "details": str(event_data.get("details", ""))[:2000],
    }

    with connect_database() as database:
        previous_rows = database.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT 200"
        ).fetchall()

        previous_events = [dict(row) for row in previous_rows]

        cursor = database.execute(
            """
            INSERT INTO events
            (timestamp, event_type, user, source_ip, region, details)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                normalized_event["timestamp"],
                normalized_event["event_type"],
                normalized_event["user"],
                normalized_event["source_ip"],
                normalized_event["region"],
                normalized_event["details"],
            ),
        )

        event_id = cursor.lastrowid

        generated_alerts = detect_alerts(
            normalized_event,
            previous_events,
        )

        for alert in generated_alerts:
            database.execute(
                """
                INSERT INTO alerts
                (event_id, created_at, severity, title, description)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    datetime.now(timezone.utc).isoformat(),
                    alert["severity"],
                    alert["title"],
                    alert["description"],
                ),
            )

        normalized_event["id"] = event_id

        return normalized_event, generated_alerts


@app.route("/")
def dashboard():
    with connect_database() as database:
        events = database.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT 100"
        ).fetchall()

        alerts = database.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT 100"
        ).fetchall()

        statistics = {
            "events": database.execute(
                "SELECT COUNT(*) FROM events"
            ).fetchone()[0],
            "alerts": database.execute(
                "SELECT COUNT(*) FROM alerts"
            ).fetchone()[0],
            "high_alerts": database.execute(
                "SELECT COUNT(*) FROM alerts WHERE severity = 'high'"
            ).fetchone()[0],
        }

    return render_template(
        "index.html",
        events=events,
        alerts=alerts,
        statistics=statistics,
    )


@app.route("/api/events", methods=["GET"])
def get_events():
    with connect_database() as database:
        rows = database.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT 200"
        ).fetchall()

    return jsonify([dict(row) for row in rows])


@app.route("/api/events", methods=["POST"])
def create_event():
    event_data = request.get_json(silent=True)

    if not isinstance(event_data, dict):
        return jsonify({
            "error": "Request body must be a JSON object"
        }), 400

    try:
        event, alerts = save_event(event_data)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    return jsonify({
        "event": event,
        "alerts": alerts,
    }), 201


@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    with connect_database() as database:
        rows = database.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT 200"
        ).fetchall()

    return jsonify([dict(row) for row in rows])


@app.route("/api/demo-data", methods=["POST"])
def load_demo_data():
    sample_file = PROJECT_FOLDER / "data" / "sample_events.jsonl"
    inserted_events = 0

    with sample_file.open("r", encoding="utf-8") as file:
        for line in file:
            if line.strip():
                save_event(json.loads(line))
                inserted_events += 1

    return jsonify({
        "inserted": inserted_events
    }), 201


initialize_database()


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", "5000")),
        debug=True,
    )