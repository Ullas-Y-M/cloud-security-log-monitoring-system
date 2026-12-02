import gzip
import json


def open_log_file(file_path):
    if file_path.name.endswith(".json.gz"):
        return gzip.open(
            file_path,
            mode="rt",
            encoding="utf-8",
        )

    return file_path.open(
        mode="r",
        encoding="utf-8",
    )


def get_user_name(user_identity):
    return (
        user_identity.get("userName")
        or user_identity.get("principalId")
        or user_identity.get("arn")
        or "unknown"
    )


def convert_event_type(cloudtrail_event):
    event_name = cloudtrail_event.get(
        "eventName",
        "",
    )

    if event_name == "ConsoleLogin":
        response_elements = cloudtrail_event.get(
            "responseElements",
            {},
        )

        login_result = response_elements.get(
            "ConsoleLogin",
            "",
        )

        if str(login_result).lower() == "failure":
            return "login_failed"

        return "login_success"

    if event_name in {
        "StopLogging",
        "DeleteTrail",
    }:
        return "cloudtrail_logging_disabled"

    if event_name in {
        "CreateAccessKey",
        "CreateUser",
        "DeleteAccessKey",
        "DeleteUser",
    }:
        return "identity_change"

    if event_name in {
        "PutBucketPolicy",
        "PutBucketAcl",
        "PutPublicAccessBlock",
    }:
        return "resource_access_change"

    return event_name.lower() or "unknown_event"


def normalize_cloudtrail_event(cloudtrail_event):
    user_identity = cloudtrail_event.get(
        "userIdentity",
        {},
    )

    event_name = cloudtrail_event.get(
        "eventName",
        "unknown_event",
    )

    event_source = cloudtrail_event.get(
        "eventSource",
        "unknown service",
    )

    return {
        "timestamp": cloudtrail_event.get(
            "eventTime",
            "1970-01-01T00:00:00Z",
        ),
        "event_type": convert_event_type(
            cloudtrail_event
        ),
        "user": get_user_name(
            user_identity
        ),
        "source_ip": cloudtrail_event.get(
            "sourceIPAddress",
            "",
        ),
        "region": cloudtrail_event.get(
            "awsRegion",
            "unknown",
        ),
        "details": (
            f"AWS event {event_name} "
            f"from {event_source}"
        ),
    }


def read_cloudtrail_records(file_path):
    with open_log_file(file_path) as file:
        document = json.load(file)

    if isinstance(document, list):
        return document

    if isinstance(document, dict):
        return document.get(
            "Records",
            [],
        )

    return []


def parse_cloudtrail_file(file_path):
    records = read_cloudtrail_records(
        file_path
    )

    return [
        normalize_cloudtrail_event(record)
        for record in records
        if isinstance(record, dict)
    ]