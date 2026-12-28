"""Stage 3: the Quarantine page, using the existing quarantine manager."""
import tkinter as tk
from tkinter import messagebox

from quarantine.manager import delete_file, restore_file
from quarantine.quarantine import load_quarantine_log


def build(app, card_class, label, button):
    """Draw the page. The last three arguments reuse the dashboard's style."""
    page = app.page
    label(page, "Quarantine", 22, bold=True).grid(row=0, column=0, sticky="w",
                                                  pady=(0, 12))
    records = load_quarantine_log()
    if not records:
        label(page, "No quarantined files.", 11).grid(row=1, column=0,
                                                      sticky="w")

    for row, record in enumerate(records, 1):
        card = card_class(page)
        card.grid(row=row, column=0, sticky="ew", pady=5)
        body = card.body
        label(body, record.get("threat", "Unknown threat"), 13,
              bold=True).pack(fill="x")
        label(body, record.get("original_path", "Unknown location"), 9,
              wraplength=700).pack(fill="x", pady=(2, 10))
        buttons = tk.Frame(body, bg=body["bg"])
        buttons.pack(anchor="w")
        button(buttons, "Restore",
               lambda r=record: run(app, r, restore_file, "Restore this file?\n"
                                    "It was detected as a threat.")
               ).pack(side="left", padx=(0, 10))
        button(buttons, "Delete permanently",
               lambda r=record: run(app, r, delete_file, "Permanently delete "
                                    "this file?\nThis cannot be undone.")
               ).pack(side="left")


def run(app, record, action, question):
    """Confirm, call the backend, report the result and refresh."""
    if not messagebox.askyesno(
            "SENTRY", f"{question}\n\n{record.get('original_path', '')}",
            icon="warning", default="no", parent=app):
        return
    try:
        success, message = action(record["id"])
    except Exception as error:
        success, message = False, str(error)
    show = messagebox.showinfo if success else messagebox.showerror
    show("SENTRY", message, parent=app)
    app.show_page("Quarantine")
