import gzip
import json

from cloud.cloudtrail_parser import (
    parse_cloudtrail_file,
)


def create_cloudtrail_record():
    return {
        "eventTime": "2026-12-03T12:00:00Z",
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin",
        "awsRegion": "ap-south-1",
        "sourceIPAddress": "203.0.113.25",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "student",
        },
        "responseElements": {
            "ConsoleLogin": "Failure",
        },
    }


def test_parse_json_cloudtrail_file(tmp_path):
    file_path = tmp_path / "cloudtrail.json"

    file_path.write_text(
        json.dumps({
            "Records": [
                create_cloudtrail_record()
            ]
        }),
        encoding="utf-8",
    )

    events = parse_cloudtrail_file(file_path)

    assert len(events) == 1
    assert events[0]["event_type"] == "login_failed"
    assert events[0]["user"] == "student"


def test_parse_gzip_cloudtrail_file(tmp_path):
    file_path = tmp_path / "cloudtrail.json.gz"

    document = json.dumps({
        "Records": [
            create_cloudtrail_record()
        ]
    }).encode("utf-8")

    with gzip.open(file_path, "wb") as file:
        file.write(document)

    events = parse_cloudtrail_file(file_path)

    assert len(events) == 1
    assert events[0]["source_ip"] == "203.0.113.25"