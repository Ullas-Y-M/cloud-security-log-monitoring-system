import json
from pathlib import Path

from app import save_event
from cloud.cloudtrail_parser import parse_cloudtrail_file


PROJECT_FOLDER = Path(__file__).resolve().parent.parent
CLOUDTRAIL_FOLDER = PROJECT_FOLDER / "data" / "cloudtrail"
STATE_FILE = CLOUDTRAIL_FOLDER / ".processed_files.json"


def load_processed_files():
    if not STATE_FILE.exists():
        return set()

    with STATE_FILE.open("r", encoding="utf-8") as file:
        return set(json.load(file))


def save_processed_files(processed_files):
    with STATE_FILE.open("w", encoding="utf-8") as file:
        json.dump(
            sorted(processed_files),
            file,
            indent=2,
        )


def find_cloudtrail_files():
    files = list(CLOUDTRAIL_FOLDER.glob("*.json"))
    files.extend(CLOUDTRAIL_FOLDER.glob("*.json.gz"))

    return sorted(
        file_path
        for file_path in files
        if file_path.name != STATE_FILE.name
    )


def ingest_cloudtrail_files():
    processed_files = load_processed_files()

    total_events = 0
    total_alerts = 0
    processed_count = 0

    cloudtrail_files = find_cloudtrail_files()

    if not cloudtrail_files:
        print("No CloudTrail files found.")
        return

    for file_path in cloudtrail_files:
        file_name = file_path.name

        if file_name in processed_files:
            print(f"Skipping already processed file: {file_name}")
            continue

        print(f"Processing: {file_name}")

        try:
            normalized_events = parse_cloudtrail_file(file_path)

            file_alerts = 0

            for event in normalized_events:
                _, alerts = save_event(event)
                file_alerts += len(alerts)

            total_events += len(normalized_events)
            total_alerts += file_alerts

            processed_files.add(file_name)
            processed_count += 1

            print(
                f"Imported {len(normalized_events)} events "
                f"and generated {file_alerts} alerts."
            )

        except Exception as error:
            print(f"Failed to process {file_name}: {error}")

    save_processed_files(processed_files)

    print()
    print("CloudTrail ingestion completed")
    print(f"Files processed: {processed_count}")
    print(f"Events imported: {total_events}")
    print(f"Alerts generated: {total_alerts}")


if __name__ == "__main__":
    ingest_cloudtrail_files()