import gzip
import json


def get_user_name(user_identity):
    return (
        user_identity.get("userName")
        or user_identity.get("principalId")
        or user_identity.get("arn")
        or "unknown"
    )


def convert_event_type(cloudtrail_event):
    event_name = cloudtrail_event.get("eventName", "")

    if event_name == "ConsoleLogin":
        response = cloudtrail_event.get("responseElements", {})
        login_result = response.get("ConsoleLogin", "")

        if str(login_result).lower() == "failure":
            return "login_failed"

        return "login_success"

    if event_name in {"StopLogging", "DeleteTrail"}:
        return "cloudtrail_logging_disabled"

    if event_name in {"CreateAccessKey", "CreateUser"}:
        return "identity_change"

    if event_name in {"PutBucketPolicy", "PutBucketAcl"}:
        return "resource_access_change"

    return event_name.lower() or "unknown_event"


def normalize_cloudtrail_event(cloudtrail_event):
    user_identity = cloudtrail_event.get("userIdentity", {})
    event_name = cloudtrail_event.get("eventName", "unknown_event")

    return {
        "timestamp": cloudtrail_event.get(
            "eventTime",
            "1970-01-01T00:00:00Z",
        ),
        "event_type": convert_event_type(cloudtrail_event),
        "user": get_user_name(user_identity),
        "source_ip": cloudtrail_event.get(
            "sourceIPAddress",
            "",
        ),
        "region": cloudtrail_event.get(
            "awsRegion",
            "unknown",
        ),
        "details": (
            f"AWS event {event_name} from "
            f"{cloudtrail_event.get('eventSource', 'unknown service')}"
        ),
    }


def read_cloudtrail_file(file_path):
    if file_path.name.endswith(".json.gz"):
        open_function = gzip.open
        open_mode = "rt"
    else:
        open_function = open
        open_mode = "r"

    with open_function(
        file_path,
        open_mode,
        encoding="utf-8",
    ) as file:
        document = json.load(file)

    return document.get("Records", [])


def parse_cloudtrail_file(file_path):
    records = read_cloudtrail_file(file_path)

    return [
        normalize_cloudtrail_event(record)
        for record in records
    ]