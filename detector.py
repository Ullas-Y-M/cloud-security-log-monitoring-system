from datetime import datetime, timedelta, timezone


def parse_time(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def detect_alerts(event, recent_events):
    alerts = []

    if event.get("event_type") == "login_failed":
        try:
            event_time = parse_time(event["timestamp"])
        except (KeyError, TypeError, ValueError):
            event_time = datetime.now(timezone.utc)

        cutoff = event_time - timedelta(minutes=5)
        matching_failures = 0

        for previous in recent_events:
            if previous.get("event_type") != "login_failed":
                continue
            if previous.get("source_ip") != event.get("source_ip"):
                continue

            try:
                if parse_time(previous["timestamp"]) >= cutoff:
                    matching_failures += 1
            except (KeyError, TypeError, ValueError):
                continue

        if matching_failures + 1 >= 5:
            alerts.append({
                "severity": "high",
                "title": "Repeated failed sign-ins",
                "description": (
                    f"At least {matching_failures + 1} failed sign-ins from "
                    f"{event.get('source_ip') or 'an unknown IP'} within five minutes."
                ),
            })

    if event.get("region", "").lower() == "unknown":
        alerts.append({
            "severity": "medium",
            "title": "Sign-in from an unusual location",
            "description": (
                f"Account {event.get('user') or 'unknown'} signed in "
                "from an unrecognized region."
            ),
        })

    if event.get("user", "").lower() in {"root", "administrator", "admin"}:
        alerts.append({
            "severity": "high",
            "title": "Privileged account activity",
            "description": (
                f"Privileged account {event['user']} generated a security event."
            ),
        })

    return alerts