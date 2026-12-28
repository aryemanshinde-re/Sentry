
import time
from pathlib import Path

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from engine.scanner import scan_file
from engine.signatures import load_signatures
from logs.monitor_log import save_monitor_record
from quarantine.quarantine import quarantine_file


class SentryMonitor(FileSystemEventHandler):

    def __init__(self):
        self.signatures = load_signatures()
        self.recent_files = {}

    def process_file(self, file_path):
        path = Path(file_path)

        if not path.is_file():
            return

        try:
            file_key = str(path.resolve()).lower()
            file_modified = path.stat().st_mtime_ns
            file_size = path.stat().st_size

            file_version = (file_modified, file_size)

            if self.recent_files.get(file_key) == file_version:
                return

            self.recent_files[file_key] = file_version

            print(f"\n[MONITOR] File detected: {path}")

            result = scan_file(path, self.signatures)

            save_monitor_record(result)

            print(f"[{result['status']}] {path}")

            if result["threat"]:

                print("\n" + "!" * 55)
                print("          SENTRY SECURITY ALERT")
                print("!" * 55)
                print(f"THREAT NAME : {result['threat']}")
                print(f"FILE PATH   : {path}")
                print("!" * 55)

                choice = input(
                    "Do you want to quarantine this file? (y/n): "
                ).strip().lower()

                if choice == "y":

                    success, message = quarantine_file(
                        str(path),
                        result["threat"]
                    )

                    if success:
                        print("[QUARANTINE SUCCESS]")
                    else:
                        print("[QUARANTINE FAILED]")

                    print(message)

                else:
                    print("[INFO] File was not quarantined.")

                print()

        except OSError as error:
            print(
                f"[MONITOR ERROR] Could not process {path}: {error}"
            )

    def on_created(self, event):
        if not event.is_directory:
            self.process_file(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.process_file(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.process_file(event.dest_path)


def start_monitoring(folder):

    target = Path(folder)

    if not target.is_dir():
        print("ERROR: Monitoring folder does not exist.")
        return

    event_handler = SentryMonitor()
    observer = Observer()

    observer.schedule(
        event_handler,
        str(target),
        recursive=True
    )

    observer.start()

    print("=" * 45)
    print("       SENTRY REAL-TIME MONITOR")
    print("=" * 45)
    print(f"Monitoring folder: {target}")
    print("Press CTRL+C to stop monitoring.")

    try:
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        print("\nStopping SENTRY monitor...")

    finally:
        observer.stop()
        observer.join()
        print("SENTRY monitor stopped.")


if __name__ == "__main__":

    folder = input(
        "Enter folder to monitor: "
    ).strip().strip('"')

    start_monitoring(folder)
