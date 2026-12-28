
import shutil
from pathlib import Path

from quarantine.quarantine import (
    STORAGE_DIR,
    load_quarantine_log,
    save_quarantine_log
)
from engine.hashing import calculate_sha256


def get_safe_storage_path(record):
    """Ensure the stored file is inside quarantine."""

    storage = STORAGE_DIR.resolve()
    stored = Path(record["stored_path"]).resolve()

    if not stored.is_relative_to(storage):
        raise ValueError("Invalid quarantine storage path.")

    return stored


def list_quarantined_files():
    """Display all quarantined files."""

    records = load_quarantine_log()

    print("\nSENTRY QUARANTINE MANAGER")
    print("=" * 45)

    if not records:
        print("No quarantined files found.")
        return

    for index, record in enumerate(records, start=1):
        print(f"\n[{index}] {record['id']}")
        print(f"Threat: {record['threat']}")
        print(f"SHA256: {record['sha256']}")
        print(f"Original: {record['original_path']}")

    print("\nTotal quarantined files:", len(records))


def restore_file(record_id):
    """Restore a quarantined file safely."""

    records = load_quarantine_log()

    record = next(
        (r for r in records if r["id"] == record_id),
        None
    )

    if record is None:
        return False, "Record not found."

    try:
        source = get_safe_storage_path(record)
        destination = Path(record["original_path"])

        if not source.is_file():
            return False, "Quarantined file is missing."

        if destination.exists():
            return False, "Original path already exists. Nothing overwritten."

        current_hash = calculate_sha256(source)

        if current_hash != record["sha256"]:
            return False, "Hash verification failed."

        destination.parent.mkdir(parents=True, exist_ok=True)

        shutil.move(str(source), str(destination))

        updated_records = [
            r for r in records if r["id"] != record_id
        ]

        try:
            save_quarantine_log(updated_records)
        except OSError:
            # Put the file back if metadata cannot be saved.
            shutil.move(str(destination), str(source))
            return False, "Could not update quarantine log."

        return True, f"Restored to: {destination}"

    except (OSError, ValueError, KeyError) as error:
        return False, f"Restore failed: {error}"


def delete_file(record_id):
    """Permanently delete a quarantined file."""

    records = load_quarantine_log()

    record = next(
        (r for r in records if r["id"] == record_id),
        None
    )

    if record is None:
        return False, "Record not found."

    try:
        source = get_safe_storage_path(record)

        if not source.is_file():
            return False, "Quarantined file is missing."

        current_hash = calculate_sha256(source)

        if current_hash != record["sha256"]:
            return False, "Hash verification failed."

        updated_records = [
            r for r in records if r["id"] != record_id
        ]

        save_quarantine_log(updated_records)

        try:
            source.unlink()
        except OSError:
            save_quarantine_log(records)
            raise

        return True, "File permanently deleted."

    except (OSError, ValueError, KeyError) as error:
        return False, f"Deletion failed: {error}"


def main():
    while True:
        print("\n" + "=" * 45)
        print("       SENTRY QUARANTINE MANAGER")
        print("=" * 45)

        print("1. View quarantined files")
        print("2. Restore a quarantined file")
        print("3. Permanently delete a quarantined file")
        print("4. Exit")

        choice = input("\nSelect an option: ").strip()

        if choice == "1":
            list_quarantined_files()

        elif choice in ("2", "3"):
            records = load_quarantine_log()

            if not records:
                print("No quarantined files available.")
                continue

            list_quarantined_files()

            try:
                number = int(input("\nEnter file number: "))
                if number < 1 or number > len(records):
                    print("Invalid file number.")
                    continue
            except ValueError:
                print("Please enter a valid number.")
                continue

            record = records[number - 1]

            if choice == "2":
                confirm = input(
                    "Restore this file? (y/n): "
                ).strip().lower()

                if confirm == "y":
                    success, message = restore_file(record["id"])
                    print(message)

            else:
                confirm = input(
                    "Permanently delete this file? (yes/no): "
                ).strip().lower()

                if confirm == "yes":
                    success, message = delete_file(record["id"])
                    print(message)
                else:
                    print("Deletion cancelled.")

        elif choice == "4":
            print("Exiting SENTRY Quarantine Manager.")
            break

        else:
            print("Invalid option. Try again.")


if __name__ == "__main__":
    main()

import shutil
from pathlib import Path

from quarantine.quarantine import (
    STORAGE_DIR,
    load_quarantine_log,
    save_quarantine_log
)
from engine.hashing import calculate_sha256


def get_safe_storage_path(record):
    """Ensure the stored file is inside quarantine."""

    storage = STORAGE_DIR.resolve()
    stored = Path(record["stored_path"]).resolve()

    if not stored.is_relative_to(storage):
        raise ValueError("Invalid quarantine storage path.")

    return stored


def list_quarantined_files():
    """Display all quarantined files."""

    records = load_quarantine_log()

    print("\nSENTRY QUARANTINE MANAGER")
    print("=" * 45)

    if not records:
        print("No quarantined files found.")
        return

    for index, record in enumerate(records, start=1):
        print(f"\n[{index}] {record['id']}")
        print(f"Threat: {record['threat']}")
        print(f"SHA256: {record['sha256']}")
        print(f"Original: {record['original_path']}")

    print("\nTotal quarantined files:", len(records))


def restore_file(record_id):
    """Restore a quarantined file safely."""

    records = load_quarantine_log()

    record = next(
        (r for r in records if r["id"] == record_id),
        None
    )

    if record is None:
        return False, "Record not found."

    try:
        source = get_safe_storage_path(record)
        destination = Path(record["original_path"])

        if not source.is_file():
            return False, "Quarantined file is missing."

        if destination.exists():
            return False, "Original path already exists. Nothing overwritten."

        current_hash = calculate_sha256(source)

        if current_hash != record["sha256"]:
            return False, "Hash verification failed."

        destination.parent.mkdir(parents=True, exist_ok=True)

        shutil.move(str(source), str(destination))

        updated_records = [
            r for r in records if r["id"] != record_id
        ]

        try:
            save_quarantine_log(updated_records)
        except OSError:
            # Put the file back if metadata cannot be saved.
            shutil.move(str(destination), str(source))
            return False, "Could not update quarantine log."

        return True, f"Restored to: {destination}"

    except (OSError, ValueError, KeyError) as error:
        return False, f"Restore failed: {error}"


def delete_file(record_id):
    """Permanently delete a quarantined file."""

    records = load_quarantine_log()

    record = next(
        (r for r in records if r["id"] == record_id),
        None
    )

    if record is None:
        return False, "Record not found."

    try:
        source = get_safe_storage_path(record)

        if not source.is_file():
            return False, "Quarantined file is missing."

        current_hash = calculate_sha256(source)

        if current_hash != record["sha256"]:
            return False, "Hash verification failed."

        updated_records = [
            r for r in records if r["id"] != record_id
        ]

        save_quarantine_log(updated_records)

        try:
            source.unlink()
        except OSError:
            save_quarantine_log(records)
            raise

        return True, "File permanently deleted."

    except (OSError, ValueError, KeyError) as error:
        return False, f"Deletion failed: {error}"


def main():
    while True:
        print("\n" + "=" * 45)
        print("       SENTRY QUARANTINE MANAGER")
        print("=" * 45)

        print("1. View quarantined files")
        print("2. Restore a quarantined file")
        print("3. Permanently delete a quarantined file")
        print("4. Exit")

        choice = input("\nSelect an option: ").strip()

        if choice == "1":
            list_quarantined_files()

        elif choice in ("2", "3"):
            records = load_quarantine_log()

            if not records:
                print("No quarantined files available.")
                continue

            list_quarantined_files()

            try:
                number = int(input("\nEnter file number: "))
                if number < 1 or number > len(records):
                    print("Invalid file number.")
                    continue
            except ValueError:
                print("Please enter a valid number.")
                continue

            record = records[number - 1]

            if choice == "2":
                confirm = input(
                    "Restore this file? (y/n): "
                ).strip().lower()

                if confirm == "y":
                    success, message = restore_file(record["id"])
                    print(message)

            else:
                confirm = input(
                    "Permanently delete this file? (yes/no): "
                ).strip().lower()

                if confirm == "yes":
                    success, message = delete_file(record["id"])
                    print(message)
                else:
                    print("Deletion cancelled.")

        elif choice == "4":
            print("Exiting SENTRY Quarantine Manager.")
            break

        else:
            print("Invalid option. Try again.")


if __name__ == "__main__":
    main()

import shutil
from pathlib import Path

from quarantine.quarantine import (
    STORAGE_DIR,
    load_quarantine_log,
    save_quarantine_log
)
from engine.hashing import calculate_sha256


def get_safe_storage_path(record):
    """Ensure the stored file is inside quarantine."""

    storage = STORAGE_DIR.resolve()
    stored = Path(record["stored_path"]).resolve()

    if not stored.is_relative_to(storage):
        raise ValueError("Invalid quarantine storage path.")

    return stored


def list_quarantined_files():
    """Display all quarantined files."""

    records = load_quarantine_log()

    print("\nSENTRY QUARANTINE MANAGER")
    print("=" * 45)

    if not records:
        print("No quarantined files found.")
        return

    for index, record in enumerate(records, start=1):
        print(f"\n[{index}] {record['id']}")
        print(f"Threat: {record['threat']}")
        print(f"SHA256: {record['sha256']}")
        print(f"Original: {record['original_path']}")

    print("\nTotal quarantined files:", len(records))


def restore_file(record_id):
    """Restore a quarantined file safely."""

    records = load_quarantine_log()

    record = next(
        (r for r in records if r["id"] == record_id),
        None
    )

    if record is None:
        return False, "Record not found."

    try:
        source = get_safe_storage_path(record)
        destination = Path(record["original_path"])

        if not source.is_file():
            return False, "Quarantined file is missing."

        if destination.exists():
            return False, "Original path already exists. Nothing overwritten."

        current_hash = calculate_sha256(source)

        if current_hash != record["sha256"]:
            return False, "Hash verification failed."

        destination.parent.mkdir(parents=True, exist_ok=True)

        shutil.move(str(source), str(destination))

        updated_records = [
            r for r in records if r["id"] != record_id
        ]

        try:
            save_quarantine_log(updated_records)
        except OSError:
            # Put the file back if metadata cannot be saved.
            shutil.move(str(destination), str(source))
            return False, "Could not update quarantine log."

        return True, f"Restored to: {destination}"

    except (OSError, ValueError, KeyError) as error:
        return False, f"Restore failed: {error}"


def delete_file(record_id):
    """Permanently delete a quarantined file."""

    records = load_quarantine_log()

    record = next(
        (r for r in records if r["id"] == record_id),
        None
    )

    if record is None:
        return False, "Record not found."

    try:
        source = get_safe_storage_path(record)

        if not source.is_file():
            return False, "Quarantined file is missing."

        current_hash = calculate_sha256(source)

        if current_hash != record["sha256"]:
            return False, "Hash verification failed."

        updated_records = [
            r for r in records if r["id"] != record_id
        ]

        save_quarantine_log(updated_records)

        try:
            source.unlink()
        except OSError:
            save_quarantine_log(records)
            raise

        return True, "File permanently deleted."

    except (OSError, ValueError, KeyError) as error:
        return False, f"Deletion failed: {error}"


def main():
    while True:
        print("\n" + "=" * 45)
        print("       SENTRY QUARANTINE MANAGER")
        print("=" * 45)

        print("1. View quarantined files")
        print("2. Restore a quarantined file")
        print("3. Permanently delete a quarantined file")
        print("4. Exit")

        choice = input("\nSelect an option: ").strip()

        if choice == "1":
            list_quarantined_files()

        elif choice in ("2", "3"):
            records = load_quarantine_log()

            if not records:
                print("No quarantined files available.")
                continue

            list_quarantined_files()

            try:
                number = int(input("\nEnter file number: "))
                if number < 1 or number > len(records):
                    print("Invalid file number.")
                    continue
            except ValueError:
                print("Please enter a valid number.")
                continue

            record = records[number - 1]

            if choice == "2":
                confirm = input(
                    "Restore this file? (y/n): "
                ).strip().lower()

                if confirm == "y":
                    success, message = restore_file(record["id"])
                    print(message)

            else:
                confirm = input(
                    "Permanently delete this file? (yes/no): "
                ).strip().lower()

                if confirm == "yes":
                    success, message = delete_file(record["id"])
                    print(message)
                else:
                    print("Deletion cancelled.")

        elif choice == "4":
            print("Exiting SENTRY Quarantine Manager.")
            break

        else:
            print("Invalid option. Try again.")


if __name__ == "__main__":
    main()
