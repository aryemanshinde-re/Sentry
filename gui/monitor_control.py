"""Stage 5: start and stop the existing watchdog monitor from the GUI."""
import queue
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox

from engine.signatures import load_signatures
from logs.monitor_log import save_monitor_record
from quarantine.quarantine import STORAGE_DIR, quarantine_file


class MonitorControl:
    def __init__(self, app):
        self.app = app
        self.observer = None          # only one monitor per SENTRY window
        self.folder = None
        self.events = []              # text lines shown on the page
        self.messages = queue.Queue()
        app.protocol("WM_DELETE_WINDOW", self.close)
        app.after(500, self.poll)

    def is_on(self):
        return self.observer is not None and self.observer.is_alive()

    def toggle(self):
        if self.is_on():
            self.stop()
        else:
            self.start()
        self.app.show_page(self.app.current)

    def start(self):
        folder = filedialog.askdirectory(parent=self.app,
                                         title="Folder to watch")
        if not folder:
            return
        folder = Path(folder).resolve()
        storage = STORAGE_DIR.resolve()
        if storage.is_relative_to(folder) or folder.is_relative_to(storage):
            messagebox.showerror("SENTRY", "Choose a folder that does not "
                                 "contain the quarantine.", parent=self.app)
            return
        if not load_signatures():
            messagebox.showerror("SENTRY", "No signatures loaded.",
                                 parent=self.app)
            return
        try:
            from watchdog.observers import Observer
            from monitor import realtime_monitor

            def record_and_notify(result):
                save_monitor_record(result)        # your normal logging
                self.messages.put(result)          # then tell the GUI

            # These change the loaded module only, not your file.
            # "n" means the monitor never waits for keyboard input;
            # the GUI asks about quarantine instead.
            realtime_monitor.input = lambda prompt="": "n"
            realtime_monitor.save_monitor_record = record_and_notify

            observer = Observer()
            observer.schedule(realtime_monitor.SentryMonitor(), str(folder),
                              recursive=True)
            observer.start()
        except Exception as error:
            messagebox.showerror("SENTRY", f"Could not start monitoring: "
                                 f"{error}", parent=self.app)
            return
        self.observer, self.folder = observer, folder

    def stop(self):
        if self.observer is not None:
            self.observer.stop()
            self.observer.join(timeout=5)
            self.observer = None

    def poll(self):
        """Handle monitor results on the main Tkinter thread."""
        changed = False
        while not self.messages.empty():
            result = self.messages.get()
            changed = True
            self.events.insert(0, f"{datetime.now():%H:%M:%S}   "
                                  f"{result['status']}   {result['file']}")
            del self.events[20:]
            if result["status"] == "THREAT":
                self.alert(result)
        if changed and self.app.current == "Real-Time Protection":
            self.app.show_page(self.app.current)
        self.app.after(500, self.poll)

    def alert(self, result):
        if not messagebox.askyesno(
                "SENTRY security alert",
                f"Threat: {result['threat']}\n{result['file']}\n\n"
                "Quarantine this file?", icon="warning", parent=self.app):
            return
        try:
            success, message = quarantine_file(result["file"], result["threat"])
        except Exception as error:
            success, message = False, str(error)
        show = messagebox.showinfo if success else messagebox.showerror
        show("SENTRY", message, parent=self.app)
        self.app.show_page(self.app.current)

    def close(self):
        self.stop()
        self.app.destroy()

    def build(self, card_class, label, button):
        """Draw the page using the dashboard's style."""
        page = self.app.page
        label(page, "Real-Time Protection", 22, bold=True).grid(
            row=0, column=0, sticky="w", pady=(0, 12))
        card = card_class(page, pad=22)
        card.grid(row=1, column=0, sticky="ew")
        label(card.body, "Monitoring is on" if self.is_on()
              else "Monitoring is off", 16, bold=True).pack(fill="x")
        label(card.body, f"Watching: {self.folder}" if self.is_on()
              else "Choose a folder to watch.", 10,
              wraplength=700).pack(fill="x", pady=(4, 14))
        button(card.body, "Stop monitoring" if self.is_on()
               else "Start monitoring", self.toggle, True).pack(anchor="w")
        label(page, "\n".join(self.events) or "No file activity yet.", 10,
              wraplength=750).grid(row=2, column=0, sticky="w", pady=16)
