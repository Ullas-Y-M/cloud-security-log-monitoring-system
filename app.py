import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, render_template, request

from detector import detect_alerts


ROOT = Path(__file__).resolve().parent
DATABASE = Path(
    os.environ.get("MONITOR_DB", ROOT / "instance" / "monitor.db")
)

app = Flask(__name__)


def connect_db():
    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with connect_db() as db:
        db.executescript("""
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
                event_id INTEGER NOT NULL REFERENCES events(id),
                created_at TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL
            );
        """)


def save_event(payload):
    for field in ("timestamp", "event_type"):
        if not payload.get(field):
            raise ValueError(f"Missing required field: {field}")

    try:
        datetime.fromisoformat(payload["timestamp"].replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        raise ValueError("timestamp must be an ISO 8601 date/time")

    normalized = {
        "timestamp": payload["timestamp"],
        "event_type": str(payload["event_type"])[:100],
        "user": str(payload.get("user", ""))[:200],
        "source_ip": str(payload.get("source_ip", ""))[:100],
        "region": str(payload.get("region", ""))[:100],
        "details": str(payload.get("details", ""))[:2000],
    }

    with connect_db() as db:
        recent_rows = db.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT 200"
        ).fetchall()
        recent_events = [dict(row) for row in recent_rows]

        cursor = db.execute(
            """
            INSERT INTO events
                (timestamp, event_type, user, source_ip, region, details)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            tuple(normalized[field] for field in (
                "timestamp",
                "event_type",
                "user",
                "source_ip",
                "region",
                "details",
            )),
        )

        event_id = cursor.lastrowid
        alerts = detect_alerts(normalized, recent_events)

        for alert in alerts:
            db.execute(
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

        normalized["id"] = event_id
        return normalized, alerts


@app.get("/")
def dashboard():
    with connect_db() as db:
        events = db.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT 100"
        ).fetchall()
        alerts = db.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT 100"
        ).fetchall()

        counts = {
            "events": db.execute(
                "SELECT COUNT(*) FROM events"
            ).fetchone()[0],
            "alerts": db.execute(
                "SELECT COUNT(*) FROM alerts"
            ).fetchone()[0],
            "high": db.execute(
                "SELECT COUNT(*) FROM alerts WHERE severity = 'high'"
            ).fetchone()[0],
        }

    return render_template(
        "index.html",
        events=events,
        alerts=alerts,
        counts=counts,
    )


@app.get("/api/events")
def list_events():
    with connect_db() as db:
        rows = db.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT 200"
        ).fetchall()

    return jsonify([dict(row) for row in rows])


@app.post("/api/events")
def create_event():
    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    try:
        event, alerts = save_event(payload)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    return jsonify({"event": event, "alerts": alerts}), 201


@app.get("/api/alerts")
def list_alerts():
    with connect_db() as db:
        rows = db.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT 200"
        ).fetchall()

    return jsonify([dict(row) for row in rows])


@app.post("/api/demo-data")
def load_demo_data():
    sample_path = ROOT / "data" / "sample_events.jsonl"
    inserted = 0

    with sample_path.open(encoding="utf-8") as sample_file:
        for line in sample_file:
            if line.strip():
                save_event(json.loads(line))
                inserted += 1

    return jsonify({"inserted": inserted}), 201


init_db()


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", "5000")),
        debug=False,
    )