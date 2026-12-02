from datetime import datetime, timedelta, timezone


PRIVILEGED_USERS = {
    "root",
    "admin",
    "administrator",
}


def parse_time(value):
    parsed = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


def repeated_failed_login_alert(event, recent_events):
    if event.get("event_type") != "login_failed":
        return []

    try:
        event_time = parse_time(event["timestamp"])
    except (KeyError, TypeError, ValueError):
        return []

    cutoff_time = event_time - timedelta(minutes=5)
    failure_count = 0

    for previous_event in recent_events:
        if previous_event.get("event_type") != "login_failed":
            continue

        if previous_event.get("source_ip") != event.get("source_ip"):
            continue

        try:
            previous_time = parse_time(previous_event["timestamp"])
        except (KeyError, TypeError, ValueError):
            continue

        if previous_time >= cutoff_time:
            failure_count += 1

    total_failures = failure_count + 1

    if total_failures < 5:
        return []

    return [{
        "severity": "high",
        "title": "Repeated failed sign-ins",
        "description": (
            f"{total_failures} failed sign-ins were detected from "
            f"{event.get('source_ip', 'unknown IP')} within five minutes."
        ),
    }]


def unusual_region_alert(event):
    if event.get("region", "").lower() != "unknown":
        return []

    return [{
        "severity": "medium",
        "title": "Sign-in from an unusual location",
        "description": (
            f"User {event.get('user', 'unknown')} generated an event "
            "from an unrecognized region."
        ),
    }]


def privileged_account_alert(event):
    user = event.get("user", "").lower()

    if user not in PRIVILEGED_USERS:
        return []

    return [{
        "severity": "high",
        "title": "Privileged account activity",
        "description": (
            f"Privileged account {event.get('user')} "
            "generated a security event."
        ),
    }]


def cloudtrail_disabled_alert(event):
    if event.get("event_type") != "cloudtrail_logging_disabled":
        return []

    return [{
        "severity": "critical",
        "title": "CloudTrail logging disabled",
        "description": (
            "CloudTrail logging was stopped or a trail was deleted."
        ),
    }]


def identity_change_alert(event):
    if event.get("event_type") != "identity_change":
        return []

    return [{
        "severity": "high",
        "title": "Cloud identity change detected",
        "description": (
            "An IAM user or access key was created or modified."
        ),
    }]


def resource_access_alert(event):
    if event.get("event_type") != "resource_access_change":
        return []

    return [{
        "severity": "high",
        "title": "Cloud resource access changed",
        "description": (
            "A cloud resource policy or access control list was modified."
        ),
    }]


def detect_alerts(event, recent_events):
    alerts = []

    alerts.extend(
        repeated_failed_login_alert(event, recent_events)
    )

    alerts.extend(
        unusual_region_alert(event)
    )

    alerts.extend(
        privileged_account_alert(event)
    )

    alerts.extend(
        cloudtrail_disabled_alert(event)
    )

    alerts.extend(
        identity_change_alert(event)
    )

    alerts.extend(
        resource_access_alert(event)
    )

    return alerts