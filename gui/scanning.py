"""Stage 2: Quick, Full and Custom Scan, using the existing engine."""
import os
import queue
import string
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from engine.scanner import scan_file
from engine.signatures import load_signatures
from logs.scan_history import save_scan_record
from logs.scan_report import save_scan_report
from quarantine.quarantine import STORAGE_DIR, quarantine_file


def error_result(path):
    return {"file": str(path), "status": "ERROR", "threat": None}


def quick_locations():
    """Folders where new files usually arrive."""
    bases = [Path.home()]
    if os.environ.get("OneDrive"):
        bases.append(Path(os.environ["OneDrive"]))
    folders = [base / name for base in bases for name in ("Downloads", "Desktop")]
    if os.environ.get("TEMP"):
        folders.append(Path(os.environ["TEMP"]))
    return [folder for folder in folders if folder.is_dir()]


def all_drives():
    """Fixed local drives on Windows, or / elsewhere."""
    if os.name != "nt":
        return [Path("/")]
    import ctypes
    return [Path(f"{letter}:\\") for letter in string.ascii_uppercase
            if ctypes.windll.kernel32.GetDriveTypeW(f"{letter}:\\") == 3]


def find_files(targets, problems, cancel):
    """List the files to scan. Unreadable folders are recorded as errors."""
    quarantine = os.path.normcase(str(STORAGE_DIR.resolve()))
    is_junction = getattr(os.path, "isjunction", lambda path: False)
    found = {}                       # a dict removes duplicates, keeps order

    def on_error(error):
        problems.append(error_result(error.filename))

    for target in targets:
        if target.is_file():
            found[str(target)] = None
            continue
        if not target.is_dir():
            problems.append(error_result(target))
            continue
        for root, folders, files in os.walk(target, onerror=on_error):
            if cancel.is_set():
                return []
            # Skip quarantine storage and Windows junctions (possible loops)
            folders[:] = [
                f for f in folders
                if os.path.normcase(os.path.join(root, f)) != quarantine
                and not is_junction(os.path.join(root, f))]
            for name in files:
                found[os.path.join(root, name)] = None
    return list(found)


def scan_worker(targets, signatures, messages, cancel):
    """Runs in the background. It never touches Tkinter directly."""
    results = []
    try:
        files = find_files(targets, results, cancel)
        total = len(files)
        for number, path in enumerate(files, 1):
            if cancel.is_set():
                break
            results.append(scan_file(path, signatures))
            if number % 20 == 0 or number == total or total < 200:
                messages.put(("progress", number, total, path))
        messages.put(("done", results, cancel.is_set()))
    except Exception as error:
        messages.put(("failed", str(error)))


class ScanWindow(tk.Toplevel):
    def __init__(self, app, label, history_name, targets, signatures):
        super().__init__(app)
        self.app, self.history_name = app, history_name
        self.messages, self.cancel = queue.Queue(), threading.Event()
        self.running = True
        self.title(f"SENTRY - {label}")
        self.geometry("820x480")
        self.configure(bg="#081226")
        self.protocol("WM_DELETE_WINDOW", self.close)

        self.status = tk.Label(self, text="Finding files...", bg="#081226",
                               fg="white", font=("Segoe UI", 13, "bold"),
                               anchor="w")
        self.status.pack(fill="x", padx=18, pady=(16, 4))
        self.current = tk.Label(self, bg="#081226", fg="#A9B8D4", anchor="w",
                                width=1)
        self.current.pack(fill="x", padx=18)
        self.bar = ttk.Progressbar(self, mode="indeterminate")
        self.bar.pack(fill="x", padx=18, pady=10)
        self.bar.start()

        self.table = ttk.Treeview(self, columns=("status", "file", "threat"),
                                  show="headings")
        for column, title, width in (("status", "Status", 80),
                                     ("file", "File", 500),
                                     ("threat", "Threat", 180)):
            self.table.heading(column, text=title)
            self.table.column(column, width=width, stretch=column == "file")
        self.table.pack(fill="both", expand=True, padx=18)
        self.button = tk.Button(self, text="Cancel scan", command=self.close,
                                bg="#F5B82E", relief="flat", padx=16, pady=6)
        self.button.pack(pady=12)
        self.threats = {}             # table row id -> scan result

        threading.Thread(target=scan_worker, daemon=True,
                         args=(targets, signatures, self.messages,
                               self.cancel)).start()
        self.after(100, self.poll)

    def poll(self):
        """Read messages from the worker on the main thread."""
        latest = None
        while not self.messages.empty():
            message = self.messages.get()
            if message[0] == "progress":
                latest = message
            elif message[0] == "done":
                return self.finish(message[1], message[2])
            else:
                return self.stop(f"Scan failed: {message[1]}")
        if latest:
            _, number, total, path = latest
            self.bar.stop()
            self.bar.config(mode="determinate", maximum=total, value=number)
            self.status.config(text=f"Scanning {number:,} of {total:,} files")
            self.current.config(text=path)
        self.after(100, self.poll)

    def stop(self, text):
        self.running = False
        self.bar.stop()
        self.status.config(text=text)
        self.current.config(text="")
        self.button.config(text="Close", state="normal")

    def finish(self, results, cancelled):
        counts = {s: sum(r["status"] == s for r in results)
                  for s in ("CLEAN", "THREAT", "ERROR")}
        if not cancelled:
            save_scan_record(self.history_name, results)
            save_scan_report(self.history_name, results)
        self.stop(("Cancelled (not saved). " if cancelled else "Scan complete. ")
                  + f"Clean: {counts['CLEAN']:,}  Threats: {counts['THREAT']:,}"
                  f"  Errors: {counts['ERROR']:,}")
        if not cancelled:
            self.bar.config(mode="determinate", maximum=1, value=1)
        order = {"THREAT": 0, "ERROR": 1, "CLEAN": 2}
        ranked = sorted(results, key=lambda r: order[r["status"]])
        for r in ranked[:1000]:
            row = self.table.insert("", "end", values=(
                r["status"], r["file"], r["threat"] or ""))
            if r["status"] == "THREAT":
                self.threats[row] = r
        if self.threats:
            self.table.selection_set(list(self.threats))
            tk.Button(self, text="Quarantine selected threats",
                      command=self.quarantine_selected, bg="#F5B82E",
                      relief="flat", padx=16, pady=6).pack(
                          before=self.button, pady=(10, 0))
        if len(ranked) > 1000:
            self.current.config(text="Showing the first 1,000 results.")
        self.app.show_page(self.app.current)          # refresh statistics

    def quarantine_selected(self):
        rows = [row for row in self.table.selection() if row in self.threats]
        if not rows:
            messagebox.showinfo("SENTRY", "Select a THREAT row first.",
                                parent=self)
            return
        if not messagebox.askyesno(
                "SENTRY", f"Move {len(rows)} file(s) to quarantine?",
                parent=self):
            return
        failures = []
        for row in rows:
            result = self.threats[row]
            try:
                success, message = quarantine_file(result["file"],
                                                   result["threat"])
            except Exception as error:
                success, message = False, str(error)
            if success:
                self.table.set(row, "status", "QUARANTINED")
                del self.threats[row]
            else:
                failures.append(f"{result['file']}: {message}")
        messagebox.showinfo("SENTRY", "\n".join(failures[:10])
                            or "Quarantine complete.", parent=self)
        self.app.show_page(self.app.current)

    def close(self):
        if self.running:
            self.cancel.set()
            self.button.config(text="Cancelling...", state="disabled")
        else:
            self.destroy()


def make_actions(app):
    """Return the functions that the dashboard buttons call."""
    active = [None]

    def start(label, history_name, targets):
        window = active[0]
        if window is not None and window.winfo_exists() and window.running:
            window.lift()
            return
        signatures = load_signatures()
        if not signatures:    # otherwise every file would look CLEAN
            messagebox.showerror("SENTRY", "No signatures loaded. Scan "
                                 "not started.", parent=app)
            return
        active[0] = ScanWindow(app, label, history_name, targets, signatures)

    def quick():
        folders = quick_locations()
        listing = "\n".join(str(f) for f in folders)
        if messagebox.askokcancel("Quick scan", f"Scan these folders?\n\n{listing}",
                                  parent=app):
            start("Quick scan", "Quick scan", folders)

    def full():
        if messagebox.askokcancel(
                "Full system scan", "This can take hours and may download "
                "online-only OneDrive files. Continue?", parent=app):
            start("Full system scan", "Full system scan", all_drives())

    def custom():
        choice = messagebox.askyesnocancel(
            "Custom scan", "Yes: choose a folder\nNo: choose a file", parent=app)
        if choice is None:
            return
        ask = filedialog.askdirectory if choice else filedialog.askopenfilename
        path = ask(parent=app)
        if path:
            start("Custom scan", str(Path(path)), [Path(path)])

    return {"quick_scan": quick, "full_scan": full, "custom_scan": custom}
