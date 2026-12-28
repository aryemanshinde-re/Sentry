
from pathlib import Path
from datetime import datetime, timezone

REPORT_DIR = Path(__file__).resolve().parent.parent / "reports"


def save_scan_report(folder, results):
    """Generate a detailed text report for a completed scan."""

    timestamp = datetime.now(timezone.utc)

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

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    filename = timestamp.strftime(
        "scan_report_%Y%m%d_%H%M%S_%f.txt"
    )

    report_path = REPORT_DIR / filename

    lines = [
        "=" * 45,
        "             SENTRY SCAN REPORT",
        "=" * 45,
        f"Date: {timestamp.isoformat()}",
        f"Folder scanned: {folder}",
        "-" * 45,
        "SCAN STATISTICS",
        "-" * 45,
        f"Files scanned: {len(scanned_files)}",
        f"Threats detected: {len(threats)}",
        f"Scanning errors: {len(errors)}",
        "-" * 45,
        "SCAN DETAILS",
        "-" * 45,
    ]

    for result in results:
        lines.append(
            f"{result['status']}: {result['file']}"
        )

        if result["threat"]:
            lines.append(f"  Threat: {result['threat']}")

    lines.extend([
        "-" * 45,
        "End of report.",
    ])

    try:
        report_path.write_text(
            "\n".join(lines),
            encoding="utf-8"
        )

        print(f"Scan report saved: {report_path}")

    except OSError as error:
        print(f"Could not save scan report: {error}")

