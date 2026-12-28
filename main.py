
from logs.scan_report import save_scan_report
from engine.scanner import scan_directory
from quarantine.quarantine import quarantine_file
from logs.scan_history import save_scan_record, view_scan_history


def main():
    print("=" * 45)
    print("          SENTRY ANTIVIRUS")
    print("=" * 45)

    target = input(
        "Enter folder path to scan: "
    ).strip().strip('"')

    results = scan_directory(target)

    print("\nSCAN RESULTS")
    print("-" * 45)

    for result in results:
        print(f"{result['status']}: {result['file']}")

        if result["threat"]:
            print(f"  Threat: {result['threat']}")

    # Calculate scan statistics
    scanned_files = [
        result for result in results
        if result["status"] in ("CLEAN", "THREAT")
    ]

    threats = [
        result for result in results
        if result["status"] == "THREAT"
    ]

    errors = [
        result for result in results
        if result["status"] == "ERROR"
    ]

    print("-" * 45)
    print(f"Files scanned: {len(scanned_files)}")
    print(f"Threats detected: {len(threats)}")
    print(f"Scanning errors: {len(errors)}")

    # Save scan history and report
    save_scan_record(target, results)
    save_scan_report(target, results)

    if threats:
        choice = input(
            "\nDo you want to quarantine detected files? (y/n): "
        ).strip().lower()

        if choice == "y":
            print("\nQUARANTINE RESULTS")
            print("-" * 45)

            for result in threats:
                success, message = quarantine_file(
                    result["file"],
                    result["threat"]
                )

                print(
                    f"{'SUCCESS' if success else 'FAILED'}: "
                    f"{result['file']}"
                )
                print(f"  {message}")

    history_choice = input(
        "\nDo you want to view scan history? (y/n): "
    ).strip().lower()

    if history_choice == "y":
        print("\nSENTRY SCAN HISTORY")
        print("=" * 45)
        view_scan_history()

    print("\nScan completed.")


if __name__ == "__main__":
    main()



    
