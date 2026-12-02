import json
import os
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, render_template, request

from detector import detect_alerts
from storage import (
    get_alerts,
    get_events,
    get_recent_events,
    get_statistics,
    initialize_database,
    insert_alert,
    insert_event,
)


PROJECT_FOLDER = Path(__file__).resolve().parent

app = Flask(__name__)


def normalize_event(event_data):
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

    return {
        "timestamp": event_data["timestamp"],
        "event_type": str(
            event_data.get("event_type", "")
        )[:100],
        "user": str(
            event_data.get("user", "")
        )[:200],
        "source_ip": str(
            event_data.get("source_ip", "")
        )[:100],
        "region": str(
            event_data.get("region", "")
        )[:100],
        "details": str(
            event_data.get("details", "")
        )[:2000],
    }


def save_event(event_data):
    event = normalize_event(event_data)

    recent_events = get_recent_events()
    alerts = detect_alerts(event, recent_events)

    event_id = insert_event(event)
    event["id"] = event_id

    created_at = datetime.now(
        timezone.utc
    ).isoformat()

    for alert in alerts:
        insert_alert(
            event_id,
            alert,
            created_at,
        )

    return event, alerts


@app.route("/")
def dashboard():
    return render_template(
        "index.html",
        events=get_events(),
        alerts=get_alerts(),
        statistics=get_statistics(),
    )


@app.route("/api/events", methods=["GET"])
def list_events():
    return jsonify(get_events(limit=200))


@app.route("/api/events", methods=["POST"])
def create_event():
    event_data = request.get_json(
        silent=True
    )

    if not isinstance(event_data, dict):
        return jsonify({
            "error": "Request body must be a JSON object"
        }), 400

    try:
        event, alerts = save_event(event_data)
    except ValueError as error:
        return jsonify({
            "error": str(error)
        }), 400

    return jsonify({
        "event": event,
        "alerts": alerts,
    }), 201


@app.route("/api/alerts", methods=["GET"])
def list_alerts():
    return jsonify(get_alerts(limit=200))


@app.route("/api/demo-data", methods=["POST"])
def load_demo_data():
    sample_file = (
        PROJECT_FOLDER
        / "data"
        / "sample_events.jsonl"
    )

    inserted_count = 0

    with sample_file.open(
        "r",
        encoding="utf-8",
    ) as file:
        for line in file:
            if line.strip():
                save_event(json.loads(line))
                inserted_count += 1

    return jsonify({
        "inserted": inserted_count
    }), 201


initialize_database()


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(
            os.environ.get(
                "PORT",
                "5000",
            )
        ),
        debug=True,
    )