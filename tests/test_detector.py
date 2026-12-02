from detector import detect_alerts


def make_event(
    event_type,
    timestamp="2026-12-03T10:04:00Z",
    user="student",
    source_ip="203.0.113.10",
    region="north",
):
    return {
        "timestamp": timestamp,
        "event_type": event_type,
        "user": user,
        "source_ip": source_ip,
        "region": region,
        "details": "Test event",
    }


def test_repeated_failed_login_alert():
    recent_events = [
        make_event(
            "login_failed",
            "2026-12-03T10:00:00Z",
        ),
        make_event(
            "login_failed",
            "2026-12-03T10:01:00Z",
        ),
        make_event(
            "login_failed",
            "2026-12-03T10:02:00Z",
        ),
        make_event(
            "login_failed",
            "2026-12-03T10:03:00Z",
        ),
    ]

    current_event = make_event("login_failed")

    alerts = detect_alerts(
        current_event,
        recent_events,
    )

    assert any(
        alert["title"] == "Repeated failed sign-ins"
        for alert in alerts
    )


def test_privileged_account_alert():
    event = make_event(
        "configuration_change",
        user="administrator",
    )

    alerts = detect_alerts(event, [])

    assert any(
        alert["title"] == "Privileged account activity"
        for alert in alerts
    )


def test_cloudtrail_disabled_alert():
    event = make_event(
        "cloudtrail_logging_disabled",
    )

    alerts = detect_alerts(event, [])

    assert any(
        alert["severity"] == "critical"
        for alert in alerts
    )


def test_identity_change_alert():
    event = make_event(
        "identity_change",
    )

    alerts = detect_alerts(event, [])

    assert any(
        alert["title"] == "Cloud identity change detected"
        for alert in alerts
    )