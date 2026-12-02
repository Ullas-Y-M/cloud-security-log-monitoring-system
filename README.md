# Cloud Security Log Monitoring System

A local cloud security log monitoring application built with Python and Flask.

The system reads CloudTrail-format logs, normalizes security events, detects suspicious activity, stores events in SQLite, and displays alerts through a web dashboard.

## Features

- CloudTrail JSON log parsing.
- Compressed `.json.gz` log support.
- Security event normalization.
- SQLite event and alert storage.
- Duplicate log prevention.
- Failed-login detection.
- Privileged-account detection.
- CloudTrail logging disabled detection.
- IAM identity change detection.
- Resource access change detection.
- Web dashboard.
- REST API.
- Automated tests.
- GitHub Actions testing.

## Technologies

- Python 3.11
- Flask
- SQLite
- pytest
- GitHub Actions

## Project Structure

```text
cloud-security-log-monitoring-system/
├── cloud/
│   ├── cloudtrail_parser.py
│   ├── local_ingestor.py
│   └── __init__.py
├── data/
│   ├── cloudtrail/
│   └── sample_events.jsonl
├── docs/
├── templates/
│   └── index.html
├── tests/
│   ├── test_cloudtrail_parser.py
│   └── test_detector.py
├── app.py
├── detector.py
├── storage.py
├── pytest.ini
├── requirements.txt
└── README.md