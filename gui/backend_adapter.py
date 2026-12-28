"""Connects the SENTRY dashboard to the existing backend (stage 1: read only)."""
import json
from datetime import datetime
from pathlib import Path

from logs.scan_history import HISTORY_FILE
from quarantine.quarantine import METADATA_FILE


def read_records(path):
    """Return the list stored in a JSON log. A missing file means no records."""
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as file:
        records = json.load(file)
    if not isinstance(records, list):
        raise ValueError("expected a list of records")
    return records


def local_time(text):
    """Turn a saved UTC timestamp into short local time."""
    try:
        return datetime.fromisoformat(text).astimezone().strftime("%d %b %H:%M")
    except (TypeError, ValueError):
        return "Unknown"


def load_dashboard_data():
    """Return the values the dashboard shows. None means 'could not read'."""
    data = {"total_files": None, "threats": None, "quarantined": None,
            "last_scan": None, "activity": [], "history": [], "warning": ""}

    try:
        history = read_records(HISTORY_FILE)
        data["total_files"] = sum(r.get("files_scanned", 0) for r in history)
        data["threats"] = sum(r.get("threats_detected", 0) for r in history)
        for record in reversed(history):          # newest first
            when = local_time(record.get("scan_time"))
            summary = (f"{record.get('files_scanned', 0)} files, "
                       f"{record.get('threats_detected', 0)} threats, "
                       f"{record.get('scanning_errors', 0)} errors")
            folder = record.get("folder_scanned", "Unknown")
            data["history"].append((when, folder, summary))
        if data["history"]:
            when, folder, summary = data["history"][0]
            data["last_scan"] = (Path(folder).name or folder, when, summary)
            data["activity"] = [(w, s) for w, _, s in data["history"][:5]]
    except (OSError, ValueError, TypeError, AttributeError) as error:
        data["warning"] += f"Could not read scan history: {error}\n"

    try:
        data["quarantined"] = len(read_records(METADATA_FILE))
    except (OSError, ValueError) as error:
        data["warning"] += f"Could not read quarantine log: {error}\n"

    return data
