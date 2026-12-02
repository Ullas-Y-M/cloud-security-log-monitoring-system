from datetime import datetime, timedelta, timezone


def parse_time(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


def detect_alerts(event, recent_events):
    alerts = []

    # Rule 1: repeated failed login attempts
    if event.get("event_type") == "login_failed":
        try:
            event_time = parse_time(event["timestamp"])
        except (KeyError, TypeError, ValueError):
            event_time = datetime.now(timezone.utc)

        cutoff_time = event_time - timedelta(minutes=5)
        matching_failures = 0

        for previous_event in recent_events:
            if previous_event.get("event_type") != "login_failed":
                continue

            if previous_event.get("source_ip") != event.get("source_ip"):
                continue

            try:
                previous_time = parse_time(previous_event["timestamp"])

                if previous_time >= cutoff_time:
                    matching_failures += 1

            except (KeyError, TypeError, ValueError):
                continue

        if matching_failures + 1 >= 5:
            alerts.append({
                "severity": "high",
                "title": "Repeated failed sign-ins",
                "description": (
                    f"At least {matching_failures + 1} failed sign-ins "
                    f"from {event.get('source_ip', 'unknown IP')} "
                    "within five minutes."
                ),
            })

    # Rule 2: unknown region
    if event.get("region", "").lower() == "unknown":
        alerts.append({
            "severity": "medium",
            "title": "Sign-in from an unusual location",
            "description": (
                f"Account {event.get('user', 'unknown')} "
                "signed in from an unrecognized region."
            ),
        })

    # Rule 3: privileged account activity
    privileged_users = {"root", "admin", "administrator"}

    if event.get("user", "").lower() in privileged_users:
        alerts.append({
            "severity": "high",
            "title": "Privileged account activity",
            "description": (
                f"Privileged account {event['user']} "
                "generated a security event."
            ),
        })

    return alerts