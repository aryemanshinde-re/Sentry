
import json
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path

from engine.hashing import calculate_sha256


BASE_DIR = Path(__file__).resolve().parent
STORAGE_DIR = BASE_DIR / "quarantined_files"
METADATA_FILE = BASE_DIR / "quarantine_log.json"


def load_quarantine_log():
    """Load quarantine metadata."""

    if not METADATA_FILE.exists():
        return []

    try:
        with METADATA_FILE.open("r", encoding="utf-8") as file:
            data = json.load(file)

        return data if isinstance(data, list) else []

    except (OSError, json.JSONDecodeError):
        print("Warning: Could not read quarantine log.")
        return []


def save_quarantine_log(records):
    """Save quarantine metadata safely."""

    temporary_file = METADATA_FILE.with_suffix(".tmp")

    with temporary_file.open("w", encoding="utf-8") as file:
        json.dump(records, file, indent=4)

    temporary_file.replace(METADATA_FILE)


def quarantine_file(file_path, threat_name):
    """Move a detected file into quarantine."""

    source = Path(file_path).resolve()

    if not source.is_file():
        return False, "File does not exist."

    STORAGE_DIR.mkdir(parents=True, exist_ok=True)

    # Prevent quarantining files already in quarantine.
    if source.is_relative_to(STORAGE_DIR.resolve()):
        return False, "File is already quarantined."

    file_hash = calculate_sha256(source)

    if file_hash is None:
        return False, "Could not calculate file hash."

    unique_name = f"{uuid.uuid4().hex}_{source.name}"
    destination = STORAGE_DIR / unique_name

    records = load_quarantine_log()

    try:
        shutil.move(str(source), str(destination))

        record = {
            "id": unique_name,
            "original_path": str(source),
            "stored_path": str(destination),
            "threat": threat_name,
            "sha256": file_hash,
            "quarantined_at": datetime.now(
                timezone.utc
            ).isoformat()
        }

        records.append(record)
        save_quarantine_log(records)

        return True, "File successfully quarantined."

    except (OSError, ValueError) as error:
        # Attempt to return the file if logging failed.
        if destination.exists() and not source.exists():
            try:
                source.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(destination), str(source))
            except OSError:
                pass

        return False, f"Quarantine failed: {error}"
