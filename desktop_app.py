"""IDS desktop app (Tkinter).

A native Windows window for the IDS project. It reads output/alerts.db in
read-only mode and scores NSL-KDD CSV rows with the trained binary model.

Tabs: Overview, Alerts, Incidents, Predict, Live Capture.

Overview, Alerts, Incidents and Predict read the saved data in
output/alerts.db. Live Capture watches this laptop and writes only to
output/live_alerts.db.

Run:  python desktop_app.py
"""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import tkinter as tk
import tkinter.font as tkfont
from tkinter import filedialog, messagebox, ttk

import live_capture
from live_capture import FEATURES

APP_TITLE = "IDS App — Intrusion Detection"
PER_PAGE = 100
PREVIEW_ROWS = 100


BG = "#e9ebe4"
PANEL = "#f7f8f2"
PANEL_2 = "#dfe3d8"
LINE = "#c9cfc3"
FG = "#14181a"
INK = "#14181a"
MUTED = "#5a6663"
ACCENT = "#14181a"
SEV_COLOR = {
    "critical": "#a8271a",
    "high": "#a0570f",
    "medium": "#7c6413",
    "low": "#31597f",
    "info": "#5a6663",
}

FROZEN = getattr(sys, "frozen", False)
BASE = Path(sys.executable).resolve().parent if FROZEN else Path(__file__).resolve().parent
BUNDLE = Path(getattr(sys, "_MEIPASS", BASE))


def resource(*parts: str) -> Path:
    """Find a file next to the exe/script first, then inside the bundle."""
    for root in (BASE, BUNDLE):
        candidate = root.joinpath(*parts)
        if candidate.exists():
            return candidate
    return BASE.joinpath(*parts)


DB_PATH = resource("output", "alerts.db")
MODEL_PATH = resource("output", "ids_binary.joblib")
LIVE_DB = BASE / "output" / "live_alerts.db"


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def query(sql: str, args: tuple = ()) -> list[sqlite3.Row]:
    with connect() as conn:
        return conn.execute(sql, args).fetchall()


def one(sql: str, args: tuple = ()):
    rows = query(sql, args)
    return rows[0][0] if rows else 0


def severity_for(score: float) -> str:
    if score >= 0.90:
        return "critical"
    if score >= 0.70:
        return "high"
    if score >= 0.40:
        return "medium"
    return "low"


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1120x720")
        self.minsize(940, 600)
        self.configure(bg=BG)
        self._model = None
        self.capturer = None
        self._live_job = None
        self._live_ifaces_filled = False
        self._iface_names: dict[str, str] = {}
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        available = {n.lower() for n in tkfont.families(self)}
        self.head_family = "Bahnschrift" if "bahnschrift" in available else "Segoe UI"
        self.mono_family = "Consolas" if "consolas" in available else "Courier New"

        self._styles()
        self._build_header()
        self._build_tabs()

        if not DB_PATH.exists():
            messagebox.showwarning(
                "No data",
                "output/alerts.db was not found.\n\n"
                "Run the Part C notebook once, then start this app again.",
            )

    # ---------- look ----------
    def _styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(".", background=BG, foreground=FG, font=("Segoe UI", 10))
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=PANEL)
        style.configure("TLabel", background=BG, foreground=FG)
        style.configure("Card.TLabel", background=PANEL, foreground=FG)
        style.configure("Muted.TLabel", background=BG, foreground=MUTED, font=("Segoe UI", 9))
        style.configure("CardMuted.TLabel", background=PANEL, foreground=MUTED, font=("Segoe UI", 9))
        style.configure("H1.TLabel", background=BG, foreground=FG, font=(self.head_family, 16, "bold"))
        style.configure("H2.TLabel", background=BG, foreground=MUTED, font=(self.head_family, 9, "bold"))
        style.configure("Value.TLabel", background=PANEL, foreground=FG, font=(self.head_family, 22, "bold"))
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=PANEL, foreground=MUTED, padding=(16, 8))
        style.map(
            "TNotebook.Tab",
            background=[("selected", PANEL_2)],
            foreground=[("selected", ACCENT)],
        )
        style.configure("TButton", background=PANEL_2, foreground=FG, padding=(12, 6), borderwidth=0)
        style.map("TButton", background=[("active", "#d2d7c9")], foreground=[("active", INK)])
        style.configure("Accent.TButton", background=ACCENT, foreground=BG, padding=(12, 6))
        style.map("Accent.TButton", background=[("active", "#2b3236")], foreground=[("active", BG)])
        style.configure("TCombobox", fieldbackground=PANEL_2, background=PANEL_2, foreground=FG)
        style.configure("TEntry", fieldbackground=PANEL_2, foreground=FG)
        style.configure(
            "Treeview",
            background=PANEL,
            fieldbackground=PANEL,
            foreground=FG,
            rowheight=24,
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading",
            background=PANEL_2,
            foreground=MUTED,
            font=(self.head_family, 9, "bold"),
            borderwidth=0,
        )
        style.map("Treeview", background=[("selected", "#264653")])
        style.configure("Vertical.TScrollbar", background=PANEL_2, troughcolor=BG, borderwidth=0)

    def _build_header(self) -> None:
        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", padx=(22, 22), pady=(16, 0))
        left = tk.Frame(head, bg=BG)
        left.pack(side="left")
        ttk.Label(left, text="IDS Console", style="H1.TLabel").pack(anchor="w")
        ttk.Label(left, text="nsl-kdd / random forest / kill chain", style="Mono.TLabel").pack(anchor="w", pady=(2, 0))
        bar = tk.Frame(self, bg=INK, height=3)
        bar.pack(fill="x", padx=(22, 22), pady=(10, 0))

    def _build_tabs(self) -> None:
        shell = tk.Frame(self, bg=BG)
        shell.pack(fill="both", expand=True, padx=(0, 22), pady=(0, 18))

        rail = tk.Frame(shell, bg=BG, width=196)
        rail.pack(side="left", fill="y", padx=(22, 0), pady=(14, 0))
        rail.pack_propagate(False)
        self._rail = rail
        self._nav: dict[str, tuple[tk.Frame, tk.Frame, tk.Label]] = {}

        body = tk.Frame(shell, bg=BG)
        body.pack(side="left", fill="both", expand=True, padx=(18, 0), pady=(14, 0))
        body.rowconfigure(0, weight=1)
        body.columnconfigure(0, weight=1)

        pages = {
            "overview": "Overview",
            "alerts": "Alerts",
            "incidents": "Incidents",
            "predict": "Predict",
            "live": "Live capture",
        }
        self.pages: dict[str, ttk.Frame] = {}
        for key, title in pages.items():
            page = ttk.Frame(body, style="TFrame", padding=(0, 0))
            page.grid(row=0, column=0, sticky="nsew")
            self.pages[key] = page

        self.tab_overview = self.pages["overview"]
        self.tab_alerts = self.pages["alerts"]
        self.tab_incidents = self.pages["incidents"]
        self.tab_predict = self.pages["predict"]
        self.tab_live = self.pages["live"]

        self._build_overview()
        self._build_alerts()
        self._build_incidents()
        self._build_predict()
        self._build_live()

        for key, title in pages.items():
            item = tk.Frame(rail, bg=BG, cursor="hand2")
            item.pack(fill="x")
            mark = tk.Frame(item, bg=BG, width=3)
            mark.pack(side="left", fill="y")
            label = tk.Label(item, text=title, bg=BG, fg=MUTED, font=("Segoe UI", 10),
                            anchor="w", padx=14, pady=8, cursor="hand2")
            label.pack(side="left", fill="x", expand=True)
            for w in (item, mark, label):
                w.bind("<Button-1>", lambda _e, k=key: self._show_tab(k))
            self._nav[key] = (item, mark, label)

        foot = tk.Frame(rail, bg=BG)
        foot.pack(side="bottom", fill="x", pady=(0, 4))
        tk.Frame(foot, bg=LINE, height=1).pack(fill="x", padx=(3, 12), pady=(0, 8))
        ttk.Label(foot, text="metrics", style="Mono.TLabel", justify="left").pack(anchor="w", padx=17)

        self._show_tab("overview")

    def _show_tab(self, key: str) -> None:
        self.current = key
        for name, (item, mark, label) in self._nav.items():
            on = name == key
            bg = PANEL_2 if on else BG
            item.configure(bg=bg)
            mark.configure(bg=ACCENT if on else bg)
            label.configure(bg=bg, fg=INK if on else MUTED,
                            font=("Segoe UI", 10, "bold" if on else "normal"))
        self.pages[key].tkraise()
        if key == "overview":
            self.load_overview()
        elif key == "alerts":
            self._fill_filter_options()
            self.load_alerts(getattr(self, "page", 1))
        elif key == "incidents":
            self.load_incidents()
        elif key == "live":
            self._fill_interfaces()
            self._refresh_live_help()
            self.load_live()

    # ---------- helpers ----------
    def _tree(self, parent, columns, widths, height=12) -> ttk.Treeview:
        outer = tk.Frame(parent, bg=LINE)
        outer.pack(fill="both", expand=True)
        inner = tk.Frame(outer, bg=PANEL)
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        tree = ttk.Treeview(inner, columns=[c for c, _ in columns], show="headings", height=height)
        for key, title in columns:
            tree.heading(key, text=title)
            tree.column(key, width=widths.get(key, 120), anchor="w", stretch=True)
        scroll = ttk.Scrollbar(inner, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        for name, color in SEV_COLOR.items():
            tree.tag_configure(name, foreground=color)
        tree.tag_configure("odd", background=PANEL)
        tree.tag_configure("even", background=PANEL_2)
        return tree

    def _card(self, parent, label: str) -> tk.Frame:
        outer = tk.Frame(parent, bg=LINE)
        inner = tk.Frame(outer, bg=PANEL)
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        ttk.Label(inner, text=label, style="CardMuted.TLabel").pack(anchor="w", padx=13, pady=(10, 0))
        value = ttk.Label(inner, text="—", style="Value.TLabel")
        value.pack(anchor="w", padx=13)
        note = ttk.Label(inner, text="", style="CardMuted.TLabel")
        note.pack(anchor="w", padx=13, pady=(0, 11))
        outer.value = value  # type: ignore[attr-defined]
        outer.note = note  # type: ignore[attr-defined]
        return outer

    # ---------- overview ----------
    def _build_overview(self) -> None:
        root = self.tab_overview

        cards = ttk.Frame(root)
        cards.pack(fill="x")
        self.card_alerts = self._card(cards, "IDS alerts")
        self.card_attacks = self._card(cards, "Attack predictions")
        self.card_malware = self._card(cards, "Malware samples")
        self.card_incidents = self._card(cards, "Correlated incidents")
        for i, card in enumerate(
            (self.card_alerts, self.card_attacks, self.card_malware, self.card_incidents)
        ):
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 10, 0))
            cards.columnconfigure(i, weight=1)

        middle = ttk.Frame(root)
        middle.pack(fill="x", pady=(14, 0))
        self.sev_canvas = self._chart_box(middle, "Severity", 0)
        self.stage_canvas = self._chart_box(middle, "Kill-chain stage", 1)

        ttk.Label(root, text="LATEST ALERTS", style="H2.TLabel").pack(anchor="w", pady=(16, 6))
        columns = [
            ("id", "ID"), ("ts", "Time"), ("src", "Source"), ("dst", "Target"),
            ("service", "Service"), ("stage", "Stage"), ("severity", "Severity"), ("score", "Score"),
        ]
        self.overview_tree = self._tree(
            root, columns, {"id": 50, "ts": 150, "src": 110, "dst": 110,
                            "service": 100, "stage": 150, "severity": 90, "score": 70},
            height=7,
        )
        self.overview_tree.column("score", anchor="e")

    def _chart_box(self, parent, title: str, column: int) -> tk.Canvas:
        box = tk.Frame(parent, bg=BG)
        box.grid(row=0, column=column, sticky="nsew", padx=(0 if column == 0 else 22, 0))
        parent.columnconfigure(column, weight=1)
        ttk.Label(box, text=title, style="H2.TLabel").pack(anchor="w", pady=(0, 7))
        canvas = tk.Canvas(box, bg=BG, highlightthickness=0, height=118)
        canvas.pack(fill="x", expand=True)
        canvas.data = []  # type: ignore[attr-defined]
        canvas.bind("<Configure>", lambda _e, c=canvas: self._draw_bars(c))
        return canvas

    def _draw_bars(self, canvas: tk.Canvas) -> None:
        canvas.delete("all")
        data = getattr(canvas, "data", [])
        width = canvas.winfo_width() or 420
        row_h = 26
        label_w = 120
        count_w = 62
        top = max((d["count"] for d in data), default=0) or 1
        for i, item in enumerate(data):
            y = 6 + i * row_h
            canvas.create_text(0, y + 8, text=item["label"], anchor="w", fill=INK, font=(self.mono_family, 9))
            track_x = label_w
            track_w = max(width - label_w - count_w - 8, 40)
            canvas.create_rectangle(track_x, y + 4, track_x + track_w, y + 13,
                                    fill=PANEL_2, outline="")
            fill_w = max(track_w * item["count"] / top, 2)
            color = SEV_COLOR.get(item["label"].lower(), ACCENT)
            canvas.create_rectangle(track_x, y + 3, track_x + fill_w, y + 13, fill=color, outline="")
            canvas.create_text(width, y + 8, text=f"{item['count']:,}", anchor="e",
                               fill=MUTED, font=(self.mono_family, 9))

    def load_overview(self) -> None:
        if not DB_PATH.exists():
            return
        alerts = one("SELECT COUNT(*) FROM ids_alerts")
        attacks = one("SELECT COUNT(*) FROM ids_alerts WHERE prediction = 'attack'")
        malware = one("SELECT COUNT(*) FROM malware_samples")
        incidents = one("SELECT COUNT(*) FROM correlated_incidents")
        window = query("SELECT MIN(ts) AS a, MAX(ts) AS b FROM ids_alerts")[0]

        self.card_alerts.value.config(text=f"{alerts:,}")
        self.card_alerts.note.config(text=f"{window['a']} to {window['b']}")
        self.card_attacks.value.config(text=f"{attacks:,}")
        self.card_attacks.note.config(
            text=f"{(100 * attacks / alerts) if alerts else 0:.1f}% of alerts"
        )
        self.card_malware.value.config(text=f"{malware:,}")
        self.card_malware.note.config(text="TUANDROMD classifier")
        self.card_incidents.value.config(text=f"{incidents:,}")
        self.card_incidents.note.config(text="alert + malware pairing")

        self.sev_canvas.data = [
            {"label": r["label"], "count": r["count"]}
            for r in query(
                "SELECT severity AS label, COUNT(*) AS count FROM ids_alerts "
                "GROUP BY severity ORDER BY count DESC"
            )
        ]
        self.stage_canvas.data = [
            {"label": r["label"], "count": r["count"]}
            for r in query(
                "SELECT stage AS label, COUNT(*) AS count FROM ids_alerts "
                "GROUP BY stage ORDER BY count DESC"
            )
        ]
        self._draw_bars(self.sev_canvas)
        self._draw_bars(self.stage_canvas)

        self.overview_tree.delete(*self.overview_tree.get_children())
        for r in query("SELECT * FROM ids_alerts ORDER BY id DESC LIMIT 8"):
            self.overview_tree.insert(
                "", "end",
                values=(r["id"], r["ts"], r["src"], r["dst"], r["service"],
                        r["stage"], r["severity"], r["score"]),
                tags=(r["severity"],),
            )

    # ---------- alerts ----------
    def _build_alerts(self) -> None:
        root = self.tab_alerts
        bar = ttk.Frame(root)
        bar.pack(fill="x")

        ttk.Label(bar, text="Severity").pack(side="left", padx=(0, 6))
        self.f_severity = ttk.Combobox(bar, width=12, state="readonly", values=["Any"])
        self.f_severity.set("Any")
        self.f_severity.pack(side="left", padx=(0, 12))

        ttk.Label(bar, text="Stage").pack(side="left", padx=(0, 6))
        self.f_stage = ttk.Combobox(bar, width=20, state="readonly", values=["Any"])
        self.f_stage.set("Any")
        self.f_stage.pack(side="left", padx=(0, 12))

        ttk.Label(bar, text="Search host or service").pack(side="left", padx=(0, 6))
        self.f_search = ttk.Entry(bar, width=24)
        self.f_search.pack(side="left", padx=(0, 12))
        self.f_search.bind("<Return>", lambda _e: self.load_alerts(1))

        ttk.Button(bar, text="Apply", style="Accent.TButton",
                   command=lambda: self.load_alerts(1)).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="Reset", command=self.reset_filters).pack(side="left")

        self.alerts_count = ttk.Label(root, text="", style="Muted.TLabel")
        self.alerts_count.pack(anchor="w", pady=(10, 6))

        columns = [
            ("id", "ID"), ("ts", "Time"), ("src", "Source"), ("dst", "Target"),
            ("protocol", "Proto"), ("service", "Service"), ("flag", "Flag"),
            ("stage", "Stage"), ("severity", "Severity"), ("score", "Score"),
        ]
        self.alerts_tree = self._tree(
            root, columns,
            {"id": 55, "ts": 145, "src": 110, "dst": 110, "protocol": 65,
             "service": 90, "flag": 60, "stage": 140, "severity": 85, "score": 65},
            height=18,
        )
        self.alerts_tree.column("score", anchor="e")

        pager = ttk.Frame(root)
        pager.pack(fill="x", pady=(8, 0))
        self.btn_prev = ttk.Button(pager, text="Previous", command=lambda: self.load_alerts(self.page - 1))
        self.btn_prev.pack(side="left")
        self.page_label = ttk.Label(pager, text="", style="Muted.TLabel")
        self.page_label.pack(side="left", padx=12)
        self.btn_next = ttk.Button(pager, text="Next", command=lambda: self.load_alerts(self.page + 1))
        self.btn_next.pack(side="left")

        self.page = 1
        self.pages_count = 1

    def _fill_filter_options(self) -> None:
        if not DB_PATH.exists():
            return
        sev = ["Any"] + [r[0] for r in query("SELECT DISTINCT severity FROM ids_alerts ORDER BY 1")]
        stage = ["Any"] + [r[0] for r in query("SELECT DISTINCT stage FROM ids_alerts ORDER BY 1")]
        self.f_severity.config(values=sev)
        self.f_stage.config(values=stage)

    def reset_filters(self) -> None:
        self.f_severity.set("Any")
        self.f_stage.set("Any")
        self.f_search.delete(0, "end")
        self.load_alerts(1)

    def load_alerts(self, page: int) -> None:
        if not DB_PATH.exists():
            return
        where, args = [], []
        severity = self.f_severity.get()
        stage = self.f_stage.get()
        text = self.f_search.get().strip()
        if severity and severity != "Any":
            where.append("severity = ?")
            args.append(severity)
        if stage and stage != "Any":
            where.append("stage = ?")
            args.append(stage)
        if text:
            where.append("(src LIKE ? OR dst LIKE ? OR service LIKE ?)")
            args.extend([f"%{text}%"] * 3)
        clause = (" WHERE " + " AND ".join(where)) if where else ""

        total = one(f"SELECT COUNT(*) FROM ids_alerts{clause}", tuple(args))
        pages = max((total + PER_PAGE - 1) // PER_PAGE, 1)
        page = min(max(page, 1), pages)
        self.page, self.pages_count = page, pages

        rows = query(
            f"SELECT * FROM ids_alerts{clause} ORDER BY id DESC LIMIT ? OFFSET ?",
            tuple(args) + (PER_PAGE, (page - 1) * PER_PAGE),
        )
        self.alerts_tree.delete(*self.alerts_tree.get_children())
        for r in rows:
            self.alerts_tree.insert(
                "", "end",
                values=(r["id"], r["ts"], r["src"], r["dst"], r["protocol"], r["service"],
                        r["flag"], r["stage"], r["severity"], r["score"]),
                tags=(r["severity"],),
            )
        self.alerts_count.config(text=f"{total:,} alerts match")
        self.page_label.config(text=f"page {page} of {self.pages_count}")
        self.btn_prev.state(["!disabled"] if page > 1 else ["disabled"])
        self.btn_next.state(["!disabled"] if page < pages else ["disabled"])

    # ---------- incidents ----------
    def _build_incidents(self) -> None:
        root = self.tab_incidents
        ttk.Label(
            root,
            text="One incident pairs an IDS alert with a malware verdict. "
                 "The risk score adds the alert severity and the malware probability.",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(0, 8))
        columns = [
            ("id", "#"), ("ts", "Alert time"), ("src", "Source"), ("dst", "Target"),
            ("stage", "Stage"), ("severity", "Severity"), ("sample", "Sample"),
            ("prob", "P(malware)"), ("risk", "Risk"),
        ]
        self.incidents_tree = self._tree(
            root, columns,
            {"id": 50, "ts": 145, "src": 100, "dst": 100, "stage": 140,
             "severity": 85, "sample": 100, "prob": 90, "risk": 60},
            height=20,
        )
        self.incidents_tree.column("prob", anchor="e")
        self.incidents_tree.column("risk", anchor="e")

    def load_incidents(self) -> None:
        if not DB_PATH.exists():
            return
        rows = query(
            "SELECT c.id, c.risk_score, a.ts, a.src, a.dst, a.stage, a.severity, "
            "m.sample_id, m.probability "
            "FROM correlated_incidents c "
            "LEFT JOIN ids_alerts a ON a.id = c.alert_id "
            "LEFT JOIN malware_samples m ON m.id = c.malware_id "
            "ORDER BY c.risk_score DESC, c.id LIMIT 1000"
        )
        self.incidents_tree.delete(*self.incidents_tree.get_children())
        for r in rows:
            self.incidents_tree.insert(
                "", "end",
                values=(r["id"], r["ts"], r["src"], r["dst"], r["stage"],
                        r["severity"], r["sample_id"], r["probability"], r["risk_score"]),
                tags=(r["severity"] or "info",),
            )

    # ---------- predict ----------
    def _build_predict(self) -> None:
        root = self.tab_predict
        ttk.Label(
            root,
            text="Score a CSV of NSL-KDD rows with the trained binary model.\n"
                 "The file needs the 41 feature columns. Extra columns such as label are ignored.",
            style="Muted.TLabel",
            justify="left",
        ).pack(anchor="w", pady=(0, 10))

        bar = ttk.Frame(root)
        bar.pack(fill="x")
        self.predict_button = ttk.Button(
            bar, text="Choose CSV and predict…", style="Accent.TButton", command=self.run_predict
        )
        self.predict_button.pack(side="left")
        self.predict_status = ttk.Label(bar, text="No file yet.", style="Muted.TLabel")
        self.predict_status.pack(side="left", padx=12)

        self.summary = ttk.Frame(root)
        self.summary.pack(fill="x", pady=(12, 8))

        columns = [("row", "Row"), ("prediction", "Prediction"), ("score", "Score"),
                   ("severity", "Severity"), ("protocol_type", "Protocol"),
                   ("service", "Service"), ("flag", "Flag")]
        self.predict_tree = self._tree(
            root, columns,
            {"row": 60, "prediction": 110, "score": 80, "severity": 100,
             "protocol_type": 90, "service": 120, "flag": 80},
            height=16,
        )
        self.predict_tree.column("score", anchor="e")

    def _get_model(self):
        if self._model is None:
            import joblib

            self._model = joblib.load(MODEL_PATH)
        return self._model

    def run_predict(self) -> None:
        path = filedialog.askopenfilename(
            title="Choose a CSV of NSL-KDD rows",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        if not MODEL_PATH.exists():
            messagebox.showerror("No model", "output/ids_binary.joblib was not found.")
            return

        self.predict_status.config(text="Scoring…")
        self.update_idletasks()

        try:
            import pandas as pd

            df = pd.read_csv(path)
        except Exception as exc:
            self.predict_status.config(text="Cannot read the file.")
            messagebox.showerror("Cannot read the CSV", str(exc))
            return

        missing = [c for c in FEATURES if c not in df.columns]
        if missing:
            self.predict_status.config(text="Columns missing.")
            messagebox.showerror(
                "Columns missing",
                "The CSV needs these columns:\n" + ", ".join(missing[:10]),
            )
            return
        if df.empty:
            messagebox.showerror("Empty file", "The CSV has no rows.")
            return

        try:
            model = self._get_model()
            X = df[FEATURES]
            pred = model.predict(X)
            proba = model.predict_proba(X)
            classes = list(model.classes_)
            idx = classes.index("attack") if "attack" in classes else -1
            scores = [float(s) for s in proba[:, idx]]
        except Exception as exc:
            self.predict_status.config(text="Scoring failed.")
            messagebox.showerror("Scoring failed", str(exc))
            return

        severities = [severity_for(s) for s in scores]
        self.predict_tree.delete(*self.predict_tree.get_children())
        for i in range(min(len(df), PREVIEW_ROWS)):
            self.predict_tree.insert(
                "", "end",
                values=(i + 1, pred[i], round(scores[i], 4), severities[i],
                        df["protocol_type"].iat[i] if "protocol_type" in df else "",
                        df["service"].iat[i] if "service" in df else "",
                        df["flag"].iat[i] if "flag" in df else ""),
                tags=(severities[i],),
            )

        attacks = sum(1 for p in pred if p == "attack")
        high = sum(1 for s in severities if s in ("high", "critical"))
        mean_score = sum(scores) / len(scores) if scores else 0.0
        self.predict_status.config(text=f"Scored {len(df):,} rows from {Path(path).name}")

        for child in self.summary.winfo_children():
            child.destroy()
        for i, (label, text) in enumerate(
            (
                ("Rows scored", f"{len(df):,}"),
                ("Predicted attack", f"{attacks:,}"),
                ("High or critical", f"{high:,}"),
                ("Mean attack score", f"{mean_score:.4f}"),
            )
        ):
            card = self._card(self.summary, label)
            card.value.config(text=text, font=(self.head_family, 16, "bold"))
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 10, 0))
            self.summary.columnconfigure(i, weight=1)

    def _on_close(self) -> None:
        if self.capturer is not None:
            self.capturer.stop()
        self.destroy()

    # ---------- live capture ----------
    def _build_live(self) -> None:
        root = self.tab_live
        ttk.Label(
            root,
            text="Watch this laptop as it happens. Each flow (one connection) goes through "
                 "the same model.\nAttack flows are saved in output/live_alerts.db. "
                 "The other tabs still show the saved data and never change.",
            style="Muted.TLabel",
            justify="left",
        ).pack(anchor="w", pady=(0, 10))

        bar = ttk.Frame(root)
        bar.pack(fill="x")
        ttk.Label(bar, text="Network card").pack(side="left", padx=(0, 6))
        self.live_iface = ttk.Combobox(bar, width=44, state="readonly", values=["Default card"])
        self.live_iface.set("Default card")
        self.live_iface.pack(side="left", padx=(0, 12))

        self.live_button = ttk.Button(
            bar, text="Start capture", style="Accent.TButton", command=self.toggle_live
        )
        self.live_button.pack(side="left", padx=(0, 10))
        self.live_state = ttk.Label(bar, text="", style="Muted.TLabel")
        self.live_state.pack(side="left")

        self.live_help_box = ttk.Frame(root)
        help_text = tk.Text(
            self.live_help_box, height=11, bg=PANEL, fg=MUTED, relief="flat",
            wrap="word", font=(self.mono_family, 9), padx=10, pady=8,
        )
        help_text.insert("1.0", live_capture.INSTALL_HELP)
        help_text.config(state="disabled")
        help_text.pack(fill="x")

        cards = ttk.Frame(root)
        cards.pack(fill="x", pady=(12, 0))
        self.live_packets = self._card(cards, "Packets seen")
        self.live_flows = self._card(cards, "Flows scored")
        self.live_attacks = self._card(cards, "Attack flows")
        self.live_normal = self._card(cards, "Normal flows")
        for i, card in enumerate(
            (self.live_packets, self.live_flows, self.live_attacks, self.live_normal)
        ):
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 10, 0))
            cards.columnconfigure(i, weight=1)

        self.live_note = ttk.Label(root, text="", style="Muted.TLabel")
        self.live_note.pack(anchor="w", pady=(12, 6))

        columns = [
            ("id", "#"), ("ts", "Time"), ("src", "Source"), ("dst", "Target"),
            ("service", "Service"), ("flag", "Flag"), ("prediction", "Pred"),
            ("severity", "Severity"), ("score", "Score"),
        ]
        self.live_tree = self._tree(
            root, columns,
            {"id": 40, "ts": 145, "src": 118, "dst": 118, "service": 92,
             "flag": 52, "prediction": 70, "severity": 80, "score": 62},
            height=14,
        )
        self.live_tree.column("score", anchor="e")
        self._refresh_live_help()

    def _refresh_live_help(self) -> None:
        ok, message = live_capture.capture_ready()
        if ok:
            self.live_help_box.pack_forget()
        else:
            self.live_help_box.pack(fill="x", pady=(12, 0), before=self.live_note)
        if not (self.capturer and self.capturer.stats["running"]):
            self.live_state.config(text=message)

    def _fill_interfaces(self) -> None:
        if self._live_ifaces_filled:
            return
        self._live_ifaces_filled = True
        items = live_capture.list_interfaces()
        self._iface_names = {label: name for label, name in items}
        self.live_iface.config(values=[label for label, _ in items])
        self.live_iface.set(items[0][0])

    def toggle_live(self) -> None:
        if self.capturer is not None and self.capturer.stats["running"]:
            self._stop_live()
            return

        ok, message = live_capture.capture_ready()
        if not ok:
            messagebox.showwarning(
                "Live capture is not ready",
                message + "\n\n" + live_capture.INSTALL_HELP,
            )
            self._refresh_live_help()
            return
        if not MODEL_PATH.exists():
            messagebox.showerror("No model", "output/ids_binary.joblib was not found.")
            return

        self._fill_interfaces()
        iface = self._iface_names.get(self.live_iface.get(), "")
        if self.capturer is None:
            self.capturer = live_capture.LiveCapturer(LIVE_DB, MODEL_PATH, severity_for)
        started, message = self.capturer.start(iface)
        if not started:
            messagebox.showerror("Cannot start", message)
            return
        self.live_button.config(text="Stop capture")
        self.live_state.config(text="Listening…")
        self._poll_live()

    def _stop_live(self) -> None:
        if self.capturer is not None:
            self.capturer.stop()
        self.live_button.config(text="Start capture")
        if self._live_job is not None:
            self.after_cancel(self._live_job)
            self._live_job = None
        self.load_live()
        error = self.capturer.stats["error"] if self.capturer else ""
        self.live_state.config(text=f"Stopped. Problem: {error[:90]}" if error else "Stopped.")

    def _poll_live(self) -> None:
        self._live_job = None
        if self.capturer is None:
            return
        stats = self.capturer.stats
        self.live_packets.value.config(text=f"{stats['packets']:,}")
        self.live_flows.value.config(text=f"{stats['flows']:,}")
        self.live_attacks.value.config(text=f"{stats['attacks']:,}")
        self.live_normal.value.config(text=f"{stats['normal']:,}")
        if stats["error"]:
            self.live_state.config(text=f"Problem: {stats['error'][:90]}")
        elif stats["running"]:
            self.live_state.config(text="Listening…")
        else:
            self.live_button.config(text="Start capture")
            self.live_state.config(text="Stopped.")
        self.load_live()
        if stats["running"]:
            self._live_job = self.after(1000, self._poll_live)

    def load_live(self) -> None:
        self.live_tree.delete(*self.live_tree.get_children())
        if self.capturer is not None:
            for i, r in enumerate(self.capturer.recent_flows(), 1):
                self.live_tree.insert(
                    "", "end",
                    values=(i, r["ts"], r["src"], r["dst"], r["service"],
                            r["flag"], r["prediction"], r["severity"], r["score"]),
                    tags=(r["severity"] or "info",),
                )
        else:
            for r in live_capture.live_alerts(LIVE_DB, limit=300):
                self.live_tree.insert(
                    "", "end",
                    values=(r["id"], r["ts"], r["src"], r["dst"], r["service"],
                            r["flag"], "attack", r["severity"], r["score"]),
                    tags=(r["severity"] or "info",),
                )
        self.live_note.config(
            text=f"{live_capture.live_total(LIVE_DB):,} attack flows saved in output/live_alerts.db"
        )


def self_test() -> int:
    """Build the window without showing it, load data, then exit."""
    app = App()
    app.withdraw()
    app.load_overview()
    app._fill_filter_options()
    app.load_alerts(1)
    app.load_incidents()
    app.load_live()
    app.update()
    has_rows = len(app.alerts_tree.get_children()) > 0
    app.destroy()
    return 0 if has_rows else 1

def main() -> None:
    app = App()
    app.load_overview()
    app._fill_filter_options()
    app.load_alerts(1)
    app.load_incidents()
    app.load_live()
    app.mainloop()


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        raise SystemExit(self_test())
    main()
