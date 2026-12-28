
from pathlib import Path

from engine.hashing import calculate_sha256
from engine.signatures import load_signatures


def scan_file(file_path, signatures):
    """Scan one file against known SHA-256 signatures."""

    path = Path(file_path)

    try:
        if not path.is_file():
            return {
                "file": str(path),
                "status": "ERROR",
                "threat": None
            }

        file_hash = calculate_sha256(path)

        if file_hash is None:
            return {
                "file": str(path),
                "status": "ERROR",
                "threat": None
            }

        if file_hash in signatures:
            return {
                "file": str(path),
                "status": "THREAT",
                "threat": signatures[file_hash]
            }

        return {
            "file": str(path),
            "status": "CLEAN",
            "threat": None
        }

    except OSError as error:
        print(f"Scanning error for {path}: {error}")
        return {
            "file": str(path),
            "status": "ERROR",
            "threat": None
        }


def scan_directory(directory):
    """Scan files inside a directory."""

    results = []
    target = Path(directory)

    if not target.exists() or not target.is_dir():
        return [{
            "file": str(target),
            "status": "ERROR",
            "threat": None
        }]

    signatures = load_signatures()

    try:
        for path in target.rglob("*"):
            if path.is_file():
                results.append(scan_file(path, signatures))

    except OSError as error:
        print(f"Directory scanning error: {error}")

    return results



