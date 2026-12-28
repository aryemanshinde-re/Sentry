"""Stage 4: list and view the reports written by logs/scan_report.py."""
import tkinter as tk
from datetime import datetime
from tkinter import messagebox
from tkinter.scrolledtext import ScrolledText

from logs.scan_report import REPORT_DIR

LIMIT = 500_000   # characters shown, so huge reports don't freeze the window


def build(app, card_class, label, button):
    """Draw the page. The last three arguments reuse the dashboard's style."""
    page = app.page
    label(page, "Reports", 22, bold=True).grid(row=0, column=0, sticky="w")
    label(page, "A report is created automatically after each completed scan.",
          11).grid(row=1, column=0, sticky="w", pady=(0, 12))

    # File names contain the date and time, so sorting puts newest first
    reports = sorted(REPORT_DIR.glob("scan_report_*.txt"), reverse=True)
    if not reports:
        label(page, "No reports yet. Run a scan to create one.", 11).grid(
            row=2, column=0, sticky="w")

    for row, path in enumerate(reports[:30], 2):
        card = card_class(page, pad=12)
        card.grid(row=row, column=0, sticky="ew", pady=4)
        saved = datetime.fromtimestamp(path.stat().st_mtime)
        button(card.body, "View", lambda p=path: show(app, p)).pack(
            side="right")
        label(card.body, saved.strftime("%d %b %Y, %H:%M:%S"), 12,
              bold=True).pack(side="left")


def show(app, path):
    """Open one report in a read-only window."""
    try:
        with path.open(encoding="utf-8") as file:
            text = file.read(LIMIT + 1)
    except (OSError, UnicodeError) as error:
        messagebox.showerror("SENTRY", f"Could not open report: {error}",
                             parent=app)
        return
    if len(text) > LIMIT:
        text = text[:LIMIT] + f"\n\n[Shortened. Full report: {path}]"
    window = tk.Toplevel(app)
    window.title(f"SENTRY - {path.name}")
    window.geometry("800x520")
    box = ScrolledText(window, font=("Consolas", 10), wrap="word")
    box.pack(fill="both", expand=True)
    box.insert("1.0", text)
    box.config(state="disabled")
