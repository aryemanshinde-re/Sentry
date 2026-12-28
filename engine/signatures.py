
import json
from pathlib import Path

DATABASE = (
    Path(__file__).resolve().parent.parent
    / "signatures"
    / "malware_hashes.json"
)


def load_signatures():
    """Load known malware hashes from the JSON database."""

    try:
        with DATABASE.open("r", encoding="utf-8") as file:
            return json.load(file)

    except (OSError, json.JSONDecodeError):
        print("Warning: Could not load signature database.")
        return {}
    
