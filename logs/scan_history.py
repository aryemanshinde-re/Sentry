

import json
from pathlib import Path
from datetime import datetime, timezone

HISTORY_FILE = Path(__file__).resolve().parent / "scan_history.json"


def save_scan_record(folder, results):
    """Save a completed scan to the history database."""

    scanned_files = [
        result for result in results
        if result["status"] in ("CLEAN", "THREAT")
    ]

    threats = [
        {
            "file": result["file"],
            "threat": result["threat"]
        }
        for result in results
        if result["status"] == "THREAT"
    ]

    errors = [
        result for result in results
        if result["status"] == "ERROR"
    ]

    record = {
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "folder_scanned": str(folder),
        "files_scanned": len(scanned_files),
        "threats_detected": len(threats),
        "scanning_errors": len(errors),
        "threats": threats
    }

    try:
        if HISTORY_FILE.exists():
            with HISTORY_FILE.open("r", encoding="utf-8") as file:
                history = json.load(file)
        else:
            history = []

        if not isinstance(history, list):
            history = []

        history.append(record)

        with HISTORY_FILE.open("w", encoding="utf-8") as file:
            json.dump(history, file, indent=4)

        print("Scan history saved successfully.")

    except (OSError, json.JSONDecodeError) as error:
        print(f"Could not save scan history: {error}")


def view_scan_history():
    """Display previous scan records."""

    if not HISTORY_FILE.exists():
        print("No scan history available.")
        return

    try:
        with HISTORY_FILE.open("r", encoding="utf-8") as file:
            history = json.load(file)

        if not isinstance(history, list):
            print("Scan history format is invalid.")
            return

        for index, record in enumerate(history, start=1):
            print(f"\nSCAN #{index}")
            print("-" * 40)
            print("Date:", record["scan_time"])
            print("Folder:", record["folder_scanned"])
            print("Files scanned:", record["files_scanned"])
            print("Threats detected:", record["threats_detected"])
            print(
                "Scanning errors:",
                record.get("scanning_errors", 0)
            )

            for threat in record["threats"]:
                print("Threat:", threat["threat"])
                print("File:", threat["file"])

    except (OSError, json.JSONDecodeError, KeyError, TypeError) as error:
        print(f"Could not read scan history: {error}")

