
import hashlib
from pathlib import Path


def calculate_sha256(file_path):
    """Calculate the SHA-256 hash of a file safely."""

    path = Path(file_path)
    sha256 = hashlib.sha256()

    try:
        with path.open("rb") as file:
            while True:
                chunk = file.read(65536)

                if not chunk:
                    break

                sha256.update(chunk)

        return sha256.hexdigest()

    except OSError as error:
        print(f"Could not read {path}: {error}")
        return None

    
