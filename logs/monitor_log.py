
import json
from pathlib import Path
from datetime import datetime, timezone

LOG_FILE = Path(__file__).resolve().parent / "monitor_log.json"


def save_monitor_record(result):
    """Save a real-time monitoring scan result."""

    record = {
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "file": result["file"],
        "status": result["status"],
        "threat": result["threat"]
    }

    try:
        if LOG_FILE.exists():
            with LOG_FILE.open("r", encoding="utf-8") as file:
                history = json.load(file)
        else:
            history = []

        if not isinstance(history, list):
            history = []

        history.append(record)

        with LOG_FILE.open("w", encoding="utf-8") as file:
            json.dump(history, file, indent=4)

    except (OSError, json.JSONDecodeError) as error:
        print(f"[LOG ERROR] Could not save monitoring record: {error}")
