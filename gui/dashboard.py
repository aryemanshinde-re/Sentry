"""SENTRY - educational antivirus prototype (GUI only).

Nothing here scans or protects anything. Connect your backend through the
`actions` dictionary and `update_dashboard()` (see the bottom of this file).
"""
import tkinter as tk
from dataclasses import dataclass, field
from tkinter import messagebox
from typing import List, Optional, Tuple

from gui import backend_adapter, quarantine_page, reports_page, scanning
from gui.monitor_control import MonitorControl

# ---------- Theme ----------
BG, SIDE, CARD, LINE = "#081226", "#040A17", "#10203D", "#233A63"
TEXT, MUTED = "#FFFFFF", "#A9B8D4"
GOLD, GOLD_HOVER, BLACK = "#F5B82E", "#FFD066", "#05070D"
FONT = "Segoe UI"   # Tk substitutes a system font if this is missing

NAV = [("⌂", "Dashboard"), ("⚡", "Quick Scan"), ("◉", "Full System Scan"),
       ("▣", "Custom Scan"), ("◈", "Real-Time Protection"),
       ("⊘", "Quarantine"), ("↺", "Scan History"), ("▤", "Reports"),
       ("⚙", "Settings")]

# Page name -> (description, action key, button text)
PAGES = {
    "Quick Scan": ("Check the places where threats most often hide.",
                   "quick_scan", "Start quick scan"),
    "Full System Scan": ("Check every accessible file on this computer.",
                         "full_scan", "Start full scan"),
    "Custom Scan": ("Choose the files or folders you want to check.",
                    "custom_scan", "Choose what to scan"),
    "Real-Time Protection": ("Watch files as they are created or changed.",
                             "toggle_protection", "Change protection"),
    "Quarantine": ("Review isolated files.", "open_quarantine",
                   "Load quarantine"),
    "Scan History": ("See earlier scans and their results.", "open_history",
                     "Load history"),
    "Reports": ("Create summaries of scan results.", "create_report",
                "Create report"),
    "Settings": ("Adjust how SENTRY behaves.", "open_settings",
                 "Open settings"),
}


@dataclass
class DashboardData:
    """Real values from your backend. None means 'not available yet'."""
    total_files: Optional[int] = None
    threats: Optional[int] = None
    quarantined: Optional[int] = None
    protection_on: Optional[bool] = None
    last_scan: Optional[Tuple[str, str, str]] = None   # type, time, result
    activity: List[Tuple[str, str]] = field(default_factory=list)  # time, event
    history: list = field(default_factory=list)
    warning: str = ""


class Card(tk.Canvas):
    """A rounded panel. Put child widgets inside `card.body`."""

    def __init__(self, parent, fill=CARD, outline=LINE, pad=18):
        super().__init__(parent, bg=parent["bg"], width=1, height=2 * pad + 20,
                         highlightthickness=0)
        self.fill, self.outline, self.pad = fill, outline, pad
        self.body = tk.Frame(self, bg=fill)
        self.window = self.create_window(pad, pad, window=self.body,
                                         anchor="nw")
        self.body.bind("<Configure>", lambda e: self._fit())
        self.bind("<Configure>", self._draw)
        self.after_idle(self._fit)   # size the card once its text is added

    def _fit(self):
        """Make the card tall enough for its contents."""
        self.body.update_idletasks()
        self.configure(height=self.body.winfo_reqheight() + 2 * self.pad)

    def _fit(self):
        """Make the panel tall enough for its contents."""
        height = self.body.winfo_reqheight() + 2 * self.pad
        if int(self["height"]) != height:
            self.configure(height=height)

    def _draw(self, event):
        self._fit()
        self._fit()
        w, h, r = event.width - 1, event.height - 1, 18
        # A smoothed polygon gives the rounded corners
        points = [r, 0, r, 0, w-r, 0, w-r, 0, w, 0, w, r, w, r, w, h-r,
                  w, h-r, w, h, w-r, h, w-r, h, r, h, r, h, 0, h, 0, h-r,
                  0, h-r, 0, r, 0, r, 0, 0]
        self.delete("shape")
        self.create_polygon(points, smooth=True, fill=self.fill,
                            outline=self.outline, tags="shape")
        self.tag_lower("shape")
        self.itemconfigure(self.window, width=max(1, w - 2 * self.pad))


def label(parent, text, size=10, color=TEXT, bold=False, **options):
    """Shortcut for a left-aligned themed label."""
    return tk.Label(parent, text=text, bg=parent["bg"], fg=color,
                    font=(FONT, size, "bold" if bold else "normal"),
                    anchor="w", justify="left", **options)


def button(parent, text, command, primary=False):
    """Flat button with hover and keyboard focus styles."""
    normal = GOLD if primary else CARD
    hover = GOLD_HOVER if primary else LINE
    widget = tk.Button(
        parent, text=text, command=command, bg=normal,
        fg=BLACK if primary else TEXT, activebackground=hover,
        activeforeground=BLACK if primary else TEXT, relief="flat", bd=0,
        font=(FONT, 11, "bold"), padx=18, pady=11, cursor="hand2",
        highlightthickness=2, highlightbackground=LINE, highlightcolor=TEXT)
    widget.bind("<Enter>", lambda e: widget.config(bg=hover))
    widget.bind("<Leave>", lambda e: widget.config(bg=normal))
    widget.bind("<Return>", lambda e: widget.invoke())
    return widget


class SentryApp(tk.Tk):
    def __init__(self, actions=None, data=None):
        super().__init__()
        self.actions = actions or scanning.make_actions(self)
        self.data = data or DashboardData()
        self.current = "Dashboard"
        self.nav_buttons = {}

        self.title("SENTRY - Antivirus Security Dashboard")
        self.geometry("1180x760")
        self.minsize(980, 640)
        self.configure(bg=BG)
        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)

        self.monitor = MonitorControl(self)
        self.actions.setdefault("toggle_protection", self.monitor.toggle)

        self._build_sidebar()
        self._build_content_area()
        self.show_page("Dashboard")

    # ---------- Layout ----------
    def _build_sidebar(self):
        side = tk.Frame(self, bg=SIDE, width=235)
        side.grid(row=0, column=0, sticky="ns")
        side.pack_propagate(False)

        brand = tk.Frame(side, bg=SIDE)
        brand.pack(fill="x", padx=20, pady=(24, 22))
        logo = tk.Canvas(brand, width=38, height=44, bg=SIDE,
                         highlightthickness=0)
        logo.create_polygon(19, 2, 36, 9, 33, 30, 19, 42, 5, 30, 2, 9,
                            fill=GOLD)
        logo.create_line(11, 22, 17, 28, 28, 15, width=4, fill=SIDE)
        logo.pack(side="left")
        label(brand, "SENTRY", 19, bold=True).pack(side="left", padx=10)

        for icon, name in NAV:
            item = tk.Button(
                side, text=f"  {icon}   {name}", anchor="w", relief="flat",
                bd=0, padx=14, pady=8, font=(FONT, 11), cursor="hand2",
                activebackground=LINE, activeforeground=TEXT,
                highlightthickness=1, highlightbackground=SIDE,
                highlightcolor=GOLD,
                command=lambda n=name: self.show_page(n))
            item.pack(fill="x", padx=10, pady=1)
            self.nav_buttons[name] = item

        label(side, "Educational prototype", 9, MUTED).pack(
            side="bottom", fill="x", padx=24, pady=16)

    def _build_content_area(self):
        """A scrollable area, so small windows never cut off content."""
        holder = tk.Frame(self, bg=BG)
        holder.grid(row=0, column=1, sticky="nsew")
        self.canvas = tk.Canvas(holder, bg=BG, highlightthickness=0)
        bar = tk.Scrollbar(holder, command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)

        self.page = tk.Frame(self.canvas, bg=BG, padx=28, pady=24)
        window = self.canvas.create_window(0, 0, window=self.page,
                                           anchor="nw")
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(
            window, width=e.width))
        self.page.bind("<Configure>", lambda e: self.canvas.configure(
            scrollregion=self.canvas.bbox("all")))
        self.bind_all("<MouseWheel>", lambda e: self._scroll(
            -1 if e.delta > 0 else 1))
        self.bind_all("<Button-4>", lambda e: self._scroll(-1))   # Linux
        self.bind_all("<Button-5>", lambda e: self._scroll(1))

    def _scroll(self, direction):
        if self.page.winfo_height() > self.canvas.winfo_height():
            self.canvas.yview_scroll(direction * 2, "units")

    # ---------- Pages ----------
    def show_page(self, name):
        self.current = name
        self.data = DashboardData(**backend_adapter.load_dashboard_data())
        self.data.protection_on = self.monitor.is_on()
        if self.data.warning:
            messagebox.showwarning("SENTRY", self.data.warning, parent=self)
        for key, item in self.nav_buttons.items():
            active = key == name
            item.config(bg=GOLD if active else SIDE,
                        fg=BLACK if active else MUTED)
        for child in self.page.winfo_children():
            child.destroy()
        self.page.columnconfigure(0, weight=1)
        if name == "Dashboard":
            self._build_dashboard()
        elif name == "Quarantine":
            quarantine_page.build(self, Card, label, button)
        elif name == "Real-Time Protection":
            self.monitor.build(Card, label, button)
        elif name == "Reports":
            reports_page.build(self, Card, label, button)
        elif name == "Scan History":
            self._build_history_page()
        else:
            self._build_feature_page(name)
        self.canvas.yview_moveto(0)

    def _build_dashboard(self):
        label(self.page, "Welcome to SENTRY", 22, bold=True).grid(
            row=0, column=0, sticky="w")
        label(self.page, "Your antivirus security dashboard", 11, MUTED).grid(
            row=1, column=0, sticky="w", pady=(0, 16))
        self._build_status_panel(2)
        self._build_statistics(3)
        self._build_history(4)

    def _build_status_panel(self, row):
        """The main panel: protection status plus the three scan buttons."""
        card = Card(self.page, outline=GOLD, pad=22)
        card.grid(row=row, column=0, sticky="ew")
        body = card.body
        body.columnconfigure(1, weight=1)

        state = self.data.protection_on
        title, detail, color = {
            None: ("Protection status unknown",
                   "The security engine is not connected yet.", GOLD),
            True: ("Real-time protection is on",
                   "Watching one folder. You choose what to quarantine.", TEXT),
            False: ("Real-time protection is off",
                    "New and changed files are not being checked.", GOLD),
        }[state]

        ring = tk.Canvas(body, width=92, height=92, bg=CARD,
                         highlightthickness=0)
        ring.create_oval(5, 5, 87, 87, outline=color, width=6,
                         dash=() if state else (8, 5))
        ring.create_text(46, 45, fill=color, font=(FONT, 26, "bold"),
                         text="?" if state is None else "✔" if state else "!")
        ring.grid(row=0, column=0, rowspan=2, padx=(0, 20))
        label(body, title, 19, color, True).grid(row=0, column=1, sticky="sw")
        label(body, detail, 11, MUTED).grid(row=1, column=1, sticky="nw")

        indicator = {None: "● Not connected", True: "● Active",
                     False: "● Inactive"}[state]
        label(body, f"Real-time: {indicator}", 10, color, True).grid(
            row=0, column=2, sticky="e")

        actions = tk.Frame(body, bg=CARD)
        actions.grid(row=2, column=0, columnspan=3, sticky="ew", pady=(18, 0))
        buttons = [("⚡  Quick scan", "quick_scan", True),
                   ("◉  Full scan", "full_scan", False),
                   ("▣  Custom scan", "custom_scan", False)]
        for col, (text, key, primary) in enumerate(buttons):
            actions.columnconfigure(col, weight=2 if primary else 1)
            button(actions, text, lambda k=key: self.run_action(k),
                   primary).grid(row=0, column=col, sticky="ew", padx=4)

    def _build_statistics(self, row):
        frame = tk.Frame(self.page, bg=BG)
        frame.grid(row=row, column=0, sticky="ew", pady=14)
        stats = [("Total files scanned", self.data.total_files),
                 ("Threats detected", self.data.threats),
                 ("Quarantined files", self.data.quarantined)]
        for col, (title, value) in enumerate(stats):
            frame.columnconfigure(col, weight=1, uniform="stat")
            card = Card(frame)
            card.grid(row=0, column=col, sticky="nsew",
                      padx=(0 if col == 0 else 7, 0 if col == 2 else 7))
            label(card.body, title, 11, MUTED).pack(fill="x")
            label(card.body, "—" if value is None else f"{value:,}",
                  30, GOLD, True).pack(fill="x")
            label(card.body,
                  "Placeholder, no data yet" if value is None
                  else "From the backend", 9, MUTED).pack(fill="x")

    def _build_history(self, row):
        frame = tk.Frame(self.page, bg=BG)
        frame.grid(row=row, column=0, sticky="ew")
        frame.columnconfigure(0, weight=2, uniform="half")
        frame.columnconfigure(1, weight=3, uniform="half")

        last = Card(frame)
        last.grid(row=0, column=0, sticky="nsew", padx=(0, 7))
        label(last.body, "Last scan", 14, bold=True).pack(fill="x")
        values = self.data.last_scan or ("No data", "No data", "No data")
        for title, value in zip(("Location", "Finished", "Result"), values):
            label(last.body, title, 9, MUTED).pack(fill="x", pady=(10, 0))
            label(last.body, value, 11).pack(fill="x")

        recent = Card(frame)
        recent.grid(row=0, column=1, sticky="nsew", padx=(7, 0))
        label(recent.body, "Recent scan activity", 14, bold=True).pack(
            fill="x", pady=(0, 8))
        if not self.data.activity:
            label(recent.body, "No activity to show.\nScan results will "
                  "appear here once the backend is connected.", 10, MUTED,
                  wraplength=330).pack(fill="x", pady=24)
        for when, event in self.data.activity[:5]:
            line = tk.Frame(recent.body, bg=CARD)
            line.pack(fill="x", pady=5)
            label(line, when, 9, GOLD, width=14).pack(side="left")
            label(line, event, 10, wraplength=280).pack(side="left")

    def _build_history_page(self):
        label(self.page, "Scan History", 22, bold=True).grid(
            row=0, column=0, sticky="w", pady=(0, 12))
        if not self.data.history:
            label(self.page, "No scans recorded yet.", 11, MUTED).grid(
                row=1, column=0, sticky="w")
        for row, (when, folder, summary) in enumerate(self.data.history, 1):
            card = Card(self.page, pad=14)
            card.grid(row=row, column=0, sticky="ew", pady=4)
            label(card.body, f"{when}    {summary}", 11, bold=True).pack(fill="x")
            label(card.body, folder, 9, MUTED, wraplength=700).pack(fill="x")

    def _build_feature_page(self, name):
        description, key, text = PAGES[name]
        label(self.page, name, 22, bold=True).grid(row=0, column=0, sticky="w")
        card = Card(self.page, pad=28)
        card.grid(row=1, column=0, sticky="ew", pady=16)
        label(card.body, description, 13).pack(fill="x")
        status = ("Backend function connected." if key in self.actions
                  else "Not available yet: no backend function is connected.")
        label(card.body, status, 10, GOLD).pack(fill="x", pady=(8, 18))
        button(card.body, text, lambda: self.run_action(key), True).pack(
            anchor="w")

    # ---------- Backend connection points ----------
    def run_action(self, key):
        handler = self.actions.get(key)
        if handler is None:
            messagebox.showinfo(
                "Not connected yet",
                "This feature is not connected to the backend. "
                "Nothing was scanned or changed.", parent=self)
            return
        try:
            handler()
        except Exception as error:   # show failures instead of hiding them
            messagebox.showerror("Action failed", str(error), parent=self)

    def update_dashboard(self, data):
        """Call from the main Tkinter thread when you have new results."""
        self.data = data
        if self.current == "Dashboard":
            self.show_page("Dashboard")


if __name__ == "__main__":
    # Later, for example:
    #   from your_backend import quick_scan
    #   SentryApp(actions={"quick_scan": quick_scan}).mainloop()
    SentryApp().mainloop()
