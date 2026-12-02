from datetime import datetime, timedelta, timezone


def parse_time(value):
    parsed = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


def detect_repeated_failures(event, recent_events):
    if event.get("event_type") != "login_failed":
        return []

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
        return [{
            "severity": "high",
            "title": "Repeated failed sign-ins",
            "description": (
                f"At least {matching_failures + 1} failed sign-ins "
                f"from {event.get('source_ip', 'unknown IP')} "
                "within five minutes."
            ),
        }]

    return []


def detect_location_alert(event):
    if event.get("region", "").lower() != "unknown":
        return []

    return [{
        "severity": "medium",
        "title": "Sign-in from an unusual location",
        "description": (
            f"Account {event.get('user', 'unknown')} "
            "generated an event from an unrecognized region."
        ),
    }]


def detect_privileged_activity(event):
    privileged_users = {
        "root",
        "admin",
        "administrator",
    }

    current_user = event.get("user", "").lower()

    if current_user not in privileged_users:
        return []

    return [{
        "severity": "high",
        "title": "Privileged account activity",
        "description": (
            f"Privileged account {event.get('user')} "
            "generated a security event."
        ),
    }]


def detect_cloudtrail_disabled(event):
    if event.get("event_type") != "cloudtrail_logging_disabled":
        return []

    return [{
        "severity": "critical",
        "title": "CloudTrail logging disabled",
        "description": (
            "CloudTrail logging was stopped or a trail was deleted. "
            "Future audit events may not be recorded."
        ),
    }]


def detect_identity_change(event):
    if event.get("event_type") != "identity_change":
        return []

    return [{
        "severity": "high",
        "title": "Cloud identity change detected",
        "description": (
            "An IAM user or access key was created or modified."
        ),
    }]


def detect_resource_access_change(event):
    if event.get("event_type") != "resource_access_change":
        return []

    return [{
        "severity": "high",
        "title": "Cloud resource access changed",
        "description": (
            "A cloud resource access policy or access control list "
            "was modified."
        ),
    }]


def detect_alerts(event, recent_events):
    alerts = []

    alerts.extend(
        detect_repeated_failures(event, recent_events)
    )

    alerts.extend(
        detect_location_alert(event)
    )

    alerts.extend(
        detect_privileged_activity(event)
    )

    alerts.extend(
        detect_cloudtrail_disabled(event)
    )

    alerts.extend(
        detect_identity_change(event)
    )

    alerts.extend(
        detect_resource_access_change(event)
    )

    return alerts