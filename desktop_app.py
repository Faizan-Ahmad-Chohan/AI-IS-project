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

import ipaddress
import os
import queue
import re
import sqlite3
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path

import tkinter as tk
import tkinter.font as tkfont
from tkinter import filedialog, messagebox, ttk

from PIL import Image, ImageDraw, ImageTk

import live_capture
import report_pdf
from live_capture import FEATURES

APP_TITLE = "IDS Console — Network Intrusion Detection"
PER_PAGE = 100
PREVIEW_ROWS = 100

# Deep Slate SOC palette inspired by SIEM / NIDS consoles.
BG = "#090f1a"
SIDEBAR = "#0c1424"
TOPBAR = "#0e1729"
PANEL = "#131e31"
PANEL_HEAD = "#1a2740"
PANEL_ALT = "#17243a"
PANEL_HOVER = "#223354"
BORDER = "#243550"
BORDER_BRIGHT = "#38527c"

FG = "#f1f5f9"
INK = "#f8fafc"
MUTED = "#a3b3c9"
DIM = "#7c8da6"

ACCENT = "#22d3ee"
ACCENT_DARK = "#0891b2"
ACCENT_BG = "#12324a"
EMERALD = "#10b981"
EMERALD_SOFT = "#34d399"
CRIMSON = "#ef4444"
AMBER = "#f59e0b"
VIOLET = "#8b5cf6"

SEV_COLOR = {
    "critical": "#f87171",
    "high": "#fb923c",
    "medium": "#fbbf24",
    "low": "#38bdf8",
    "info": "#94a3b8",
    "normal": "#34d399",
}

SEV_BADGE_BG = {
    "critical": "#45121b",
    "high": "#431f10",
    "medium": "#3d2e0b",
    "low": "#0f2e47",
    "info": "#1e293b",
    "normal": "#0c3529",
}

STAGE_COLORS = [
    "#38bdf8",
    "#10b981",
    "#f59e0b",
    "#8b5cf6",
    "#f87171",
    "#64748b",
]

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
REPORT_DIR = BASE / "output" / "reports"
BLOCK_PREFIX = "IDS block "


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=5.0)
    conn.execute("PRAGMA busy_timeout = 5000")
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


def _hex_rgb(code: str) -> tuple[int, int, int]:
    h = code.lstrip("#")
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))


def _mix_rgba(code: str, alpha: int) -> tuple[int, int, int, int]:
    r, g, b = _hex_rgb(code)
    return (r, g, b, alpha)


def make_shield_icon(size: int = 34) -> ImageTk.PhotoImage:
    """Draw a crisp anti-aliased shield logo icon for the top command bar."""
    s = 2
    w = size * s
    im = Image.new("RGBA", (w, w), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)

    d.rounded_rectangle([2, 2, w - 3, w - 3], radius=16, fill=_mix_rgba("#0c243d", 255),
                        outline=_mix_rgba(ACCENT, 220), width=3)
    cx = w // 2
    pts = [
        (cx, 12),
        (w - 14, 19),
        (w - 15, int(w * 0.56)),
        (cx, w - 11),
        (15, int(w * 0.56)),
        (14, 19),
    ]
    d.polygon(pts, fill=_mix_rgba(ACCENT_DARK, 180), outline=_mix_rgba("#7dd3fc", 255))
    # Pulse line inside shield
    py = int(w * 0.50)
    d.line(
        [(cx - 14, py), (cx - 6, py), (cx - 2, py - 9), (cx + 3, py + 9), (cx + 7, py), (cx + 14, py)],
        fill=(248, 250, 252, 255),
        width=3,
        joint="curve",
    )
    return ImageTk.PhotoImage(im.resize((size, size), Image.Resampling.LANCZOS))


def make_nav_icon(kind: str, color: str, size: int = 16) -> ImageTk.PhotoImage:
    """Draw clean vector-style navigation icons at 2x scale."""
    s = 2
    w = size * s
    im = Image.new("RGBA", (w, w), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    c = _mix_rgba(color, 255)
    lw = 3

    if kind == "overview":
        gap = 4
        half = w // 2 - 2
        d.rounded_rectangle([3, 3, half, half], radius=3, outline=c, width=lw)
        d.rounded_rectangle([half + gap, 3, w - 4, half], radius=3, outline=c, width=lw)
        d.rounded_rectangle([3, half + gap, half, w - 4], radius=3, outline=c, width=lw)
        d.rounded_rectangle([half + gap, half + gap, w - 4, w - 4], radius=3, fill=c)
    elif kind == "alerts":
        cx = w // 2
        d.polygon([(cx, 4), (w - 4, w - 5), (4, w - 5)], outline=c, width=lw)
        d.line([(cx, 12), (cx, 19)], fill=c, width=lw)
        d.ellipse([cx - 2, 22, cx + 2, 26], fill=c)
    elif kind == "incidents":
        d.rounded_rectangle([4, 9, 18, 23], radius=5, outline=c, width=lw)
        d.rounded_rectangle([14, 9, 28, 23], radius=5, outline=c, width=lw)
    elif kind == "predict":
        d.polygon([(6, 3), (20, 3), (26, 9), (26, 28), (6, 28)], outline=c, width=lw)
        d.line([(10, 14), (22, 14)], fill=c, width=2)
        d.line([(10, 19), (22, 19)], fill=c, width=2)
        d.line([(10, 24), (17, 24)], fill=c, width=2)
    else:  # live
        cx = cy = w // 2
        d.ellipse([4, 4, w - 5, w - 5], outline=_mix_rgba(color, 130), width=2)
        d.ellipse([9, 9, w - 10, w - 10], outline=_mix_rgba(color, 200), width=2)
        d.ellipse([cx - 4, cy - 4, cx + 4, cy + 4], fill=c)

    return ImageTk.PhotoImage(im.resize((size, size), Image.Resampling.LANCZOS))


def make_kpi_badge(kind: str, bg_hex: str, size: int = 44) -> ImageTk.PhotoImage:
    """Draw a TippingPoint-style colored rounded square icon badge for KPI cards."""
    s = 2
    w = size * s
    im = Image.new("RGBA", (w, w), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([0, 0, w - 1, w - 1], radius=18, fill=_mix_rgba(bg_hex, 255))

    white = (248, 250, 252, 255)
    soft = (248, 250, 252, 180)
    cx = cy = w // 2

    if kind == "alerts":
        d.polygon([(cx, 20), (w - 22, w - 22), (22, w - 22)], outline=white, width=4)
        d.line([(cx, 35), (cx, 49)], fill=white, width=4)
        d.ellipse([cx - 3, 55, cx + 3, 61], fill=white)
    elif kind == "attacks":
        pts = [(cx, 18), (w - 24, 26), (w - 25, 50), (cx, w - 18), (25, 50), (24, 26)]
        d.polygon(pts, outline=white, width=4)
        d.line([(cx - 10, cy - 6), (cx + 10, cy + 12)], fill=white, width=4)
        d.line([(cx + 10, cy - 6), (cx - 10, cy + 12)], fill=white, width=4)
    elif kind == "malware":
        d.ellipse([28, 28, w - 28, w - 28], outline=white, width=4)
        d.line([(cx, 20), (cx, w - 20)], fill=soft, width=3)
        d.line([(20, cy), (w - 20, cy)], fill=soft, width=3)
        d.ellipse([cx - 6, cy - 6, cx + 6, cy + 6], fill=white)
    elif kind == "incidents":
        d.rounded_rectangle([20, 32, 48, 56], radius=10, outline=white, width=4)
        d.rounded_rectangle([40, 32, 68, 56], radius=10, outline=white, width=4)
    elif kind == "packets":
        d.line([(22, 56), (34, 42), (46, 48), (64, 28)], fill=white, width=4, joint="curve")
        d.ellipse([60, 24, 68, 32], fill=white)
        d.line([(22, 62), (66, 62)], fill=soft, width=3)
    elif kind == "flows":
        d.line([(22, 34), (62, 34)], fill=white, width=4)
        d.polygon([(56, 26), (68, 34), (56, 42)], fill=white)
        d.line([(26, 54), (66, 54)], fill=soft, width=4)
        d.polygon([(32, 46), (20, 54), (32, 62)], fill=soft)
    elif kind == "normal":
        d.ellipse([22, 22, w - 22, w - 22], outline=white, width=4)
        d.line([(32, 45), (41, 54), (57, 34)], fill=white, width=5, joint="curve")
    else:  # rows / score
        d.rounded_rectangle([22, 24, w - 22, w - 24], radius=6, outline=white, width=4)
        d.line([(30, 38), (w - 30, 38)], fill=white, width=3)
        d.line([(30, 50), (w - 38, 50)], fill=soft, width=3)

    return ImageTk.PhotoImage(im.resize((size, size), Image.Resampling.LANCZOS))


def find_local_process(ip: str, port: int) -> tuple[str, str]:
    """Find the program on this laptop that talks to ip:port.

    Returns (text, error). The text names the program and its process ID.
    """
    try:
        run = subprocess.run(
            ["netstat", "-ano"], capture_output=True, text=True, timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception as exc:
        return "", f"netstat failed: {exc}"

    needle = f"{ip}:{port}"
    pids: list[str] = []
    for line in run.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[3].upper() == "ESTABLISHED" and needle in (parts[1], parts[2]):
            if parts[4].isdigit() and parts[4] not in pids:
                pids.append(parts[4])

    if not pids:
        return "", ("No open connection to this address now. "
                     "Most flows close before they are scored.")

    names = []
    for pid in pids[:5]:
        name = "?"
        try:
            out = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                capture_output=True, text=True, timeout=15,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            ).stdout.strip()
            if out:
                name = out.split(",")[0].strip('"')
        except Exception:
            pass
        names.append(f"{name} (PID {pid})")
    return ", ".join(names), ""


def _valid_ip(value: str) -> str:
    """Return canonical IP text if value is a valid IPv4/IPv6 address, else ''."""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return ""


def _parse_blocked_ips(output: str) -> list[str]:
    """Extract canonical IPs from active IDS block rules in netsh output."""
    rule_re = re.compile(rf"^{re.escape(BLOCK_PREFIX)}\s*(.+?)\s*\((?:in|out)\)$")
    blocked: list[str] = []
    for block in re.split(r"\r?\n\s*\r?\n", output):
        lines = [ln for ln in block.splitlines() if ln.strip()]
        if not lines:
            continue
        sep = next(
            (idx for idx, ln in enumerate(lines)
             if ln.strip().startswith("---") and set(ln.strip()) == {"-"}),
            None,
        )
        if sep is None or sep == 0:
            continue
        header = lines[:sep]
        if ":" not in header[0]:
            continue
        first = header[0].split(":", 1)[1].strip()
        rule_name = "".join([first] + [ln.strip() for ln in header[1:]])
        match = rule_re.match(rule_name)
        if not match:
            continue
        clean_ip = _valid_ip(match.group(1))
        if not clean_ip:
            continue
        fields: dict[str, str] = {}
        for ln in lines[sep + 1:]:
            if ":" in ln:
                key, _, val = ln.partition(":")
                fields[key.strip().lower()] = val.strip().lower()
        if fields.get("enabled", "yes") != "yes":
            continue
        if fields.get("action", "block") != "block":
            continue
        if clean_ip not in blocked:
            blocked.append(clean_ip)
    return blocked


def firewall_blocked_ips() -> tuple[bool, list[str]]:
    """Read current Windows Firewall rules and return active IDS-blocked IPs."""
    try:
        run = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
            capture_output=True, text=True, errors="replace", timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        return False, []
    if run.returncode == 0:
        return True, _parse_blocked_ips(run.stdout)
    combined = f"{run.stdout}\n{run.stderr}".lower()
    if "no rules match" in combined:
        return True, []
    return False, []


def firewall_block(ip: str) -> tuple[bool, str]:
    """Add a Windows Firewall block rule for one address, both directions."""
    clean_ip = _valid_ip(ip)
    if not clean_ip:
        return False, f"Invalid IP address: {ip!r}"
    messages = []
    for direction in ("in", "out"):
        name = f"{BLOCK_PREFIX}{clean_ip} ({direction})"
        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={name}", f"dir={direction}", "action=block", f"remoteip={clean_ip}",
        ]
        try:
            run = subprocess.run(
                cmd, capture_output=True, text=True, timeout=20,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception as exc:
            return False, f"netsh failed: {exc}"
        if run.returncode != 0:
            return False, (run.stderr or run.stdout or "netsh returned an error").strip()
        messages.append(name)
    return True, "\n".join(messages)


def firewall_unblock(ip: str) -> tuple[bool, str]:
    """Remove the block rules that firewall_block made for this address."""
    clean_ip = _valid_ip(ip)
    if not clean_ip:
        return False, f"Invalid IP address: {ip!r}"
    removed = 0
    for direction in ("in", "out"):
        name = f"{BLOCK_PREFIX}{clean_ip} ({direction})"
        try:
            run = subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"],
                capture_output=True, text=True, timeout=20,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception as exc:
            return False, f"netsh failed: {exc}"
        if run.returncode == 0:
            removed += 1
    if not removed:
        return False, f"No IDS block rule found for {clean_ip}."
    return True, f"Removed {removed} rule(s) for {clean_ip}."


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        screen_w = self.winfo_screenwidth()
        screen_h = self.winfo_screenheight()
        # Keep the whole window above the Windows taskbar on 1366x768 and larger screens.
        width = min(1260, max(980, screen_w - 60))
        height = min(700, max(560, screen_h - 104))
        x = max(0, (screen_w - width) // 2)
        self.geometry(f"{width}x{height}+{x}+8")
        self.minsize(960, 560)
        self.configure(bg=BG)

        self._model = None
        self.capturer = None
        self._live_job = None
        self._live_rows: dict[str, dict] = {}
        self._live_signature = None
        self._alert_rows: dict[str, dict] = {}
        self._incident_rows: dict[str, dict] = {}
        self._predict_rows: dict[str, dict] = {}
        self._blocked: list[str] = []
        self._blocked_loaded = False
        self._blocked_seq = 0
        self._live_ifaces_filled = False
        self._iface_names: dict[str, str] = {}
        self._live_db_ready = False
        self._predict_path: str | None = None
        self._score_seq = 0
        self._img_refs: list[ImageTk.PhotoImage] = []
        self._nav_icons: dict[str, tuple[ImageTk.PhotoImage, ImageTk.PhotoImage]] = {}
        self.current = "overview"
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        available = {n.lower() for n in tkfont.families(self)}
        self.head_family = "Bahnschrift" if "bahnschrift" in available else "Segoe UI"
        self.mono_family = "Consolas" if "consolas" in available else "Courier New"

        self._styles()
        self._build_header()
        self._build_tabs()
        self._bind_keys()

        if not DB_PATH.exists():
            messagebox.showwarning(
                "No data",
                "output/alerts.db was not found.\n\n"
                "Run the Part C notebook once, then start this app again.",
            )

    # ---------- theme & helpers ----------
    def _styles(self) -> None:
        self.option_add("*TCombobox*Listbox.background", PANEL_HEAD)
        self.option_add("*TCombobox*Listbox.foreground", FG)
        self.option_add("*TCombobox*Listbox.selectBackground", ACCENT_DARK)
        self.option_add("*TCombobox*Listbox.selectForeground", INK)
        self.option_add("*TCombobox*Listbox.font", ("Segoe UI", 10))

        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(".", background=BG, foreground=FG, font=("Segoe UI", 10))
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=FG)

        style.configure(
            "TButton",
            background=PANEL_HEAD, foreground=FG,
            padding=(14, 7), borderwidth=0, relief="flat",
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "TButton",
            background=[("active", PANEL_HOVER), ("disabled", PANEL)],
            foreground=[("active", INK), ("disabled", DIM)],
        )
        style.configure(
            "Accent.TButton",
            background=ACCENT_DARK, foreground=INK,
            padding=(16, 7), borderwidth=0, relief="flat",
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "Accent.TButton",
            background=[("active", "#0369a1"), ("disabled", PANEL_HEAD)],
            foreground=[("active", INK), ("disabled", DIM)],
        )
        style.configure(
            "LiveGo.TButton",
            background="#059669", foreground=INK,
            padding=(16, 7), borderwidth=0, relief="flat",
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "LiveGo.TButton",
            background=[("active", "#047857")],
            foreground=[("active", INK)],
        )
        style.configure(
            "Signal.TButton",
            background="#dc2626", foreground=INK,
            padding=(14, 7), borderwidth=0, relief="flat",
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "Signal.TButton",
            background=[("active", "#b91c1c"), ("disabled", "#2a1820")],
            foreground=[("active", INK), ("disabled", "#7f555b")],
        )
        style.configure(
            "TCombobox",
            fieldbackground=PANEL_HEAD, background=PANEL_HEAD,
            foreground=FG, arrowcolor=ACCENT, bordercolor=BORDER,
            lightcolor=BORDER, darkcolor=BORDER, padding=(8, 5),
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", PANEL_HEAD)],
            foreground=[("readonly", FG)],
        )
        style.configure(
            "TEntry",
            fieldbackground=PANEL_HEAD, foreground=FG,
            insertcolor=ACCENT, bordercolor=BORDER,
            lightcolor=BORDER, darkcolor=BORDER, padding=(8, 5),
        )
        # Strip clam's bright outer Treeview border so tables sit cleanly inside SOC cards.
        style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.configure(
            "Treeview",
            background=PANEL, fieldbackground=PANEL, foreground=FG,
            rowheight=31, borderwidth=0, relief="flat",
            font=("Segoe UI", 10),
        )
        style.configure(
            "Treeview.Heading",
            background=PANEL_HEAD, foreground=MUTED,
            font=(self.head_family, 10, "bold"),
            borderwidth=0, relief="flat", padding=(10, 9),
        )
        style.map("Treeview.Heading", background=[("active", PANEL_HOVER)], foreground=[("active", INK)])
        style.map("Treeview", background=[("selected", "#155e75")], foreground=[("selected", "#ffffff")])
        style.configure(
            "Vertical.TScrollbar",
            background="#2b4066", troughcolor=PANEL, width=13,
            arrowcolor=MUTED, bordercolor=PANEL,
            darkcolor="#2b4066", lightcolor="#2b4066", relief="flat",
        )
        style.map("Vertical.TScrollbar", background=[("active", BORDER_BRIGHT)])

    def _panel(self, parent, title: str | None = None, right_widget_fn=None) -> tuple[tk.Frame, tk.Frame]:
        """Create a bordered SOC card panel with an optional dark title header strip."""
        outer = tk.Frame(parent, bg=BORDER)
        inner = tk.Frame(outer, bg=PANEL)
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        if title is not None:
            head = tk.Frame(inner, bg=PANEL_HEAD, height=38)
            head.pack(fill="x")
            head.pack_propagate(False)
            tk.Frame(head, bg=ACCENT, width=3).pack(side="left", fill="y")
            tk.Label(
                head, text=title.upper(), bg=PANEL_HEAD, fg=FG,
                font=(self.head_family, 10, "bold"), padx=13,
            ).pack(side="left", fill="y")
            if right_widget_fn is not None:
                right_widget_fn(head)
            tk.Frame(inner, bg=BORDER, height=1).pack(fill="x")
        body = tk.Frame(inner, bg=PANEL)
        body.pack(fill="both", expand=True)
        return outer, body

    def _tree(self, parent, columns, widths, height=12, title: str | None = None,
              right_widget_fn=None) -> tuple[ttk.Treeview, tk.Frame]:
        outer, body = self._panel(parent, title=title, right_widget_fn=right_widget_fn)
        tree = ttk.Treeview(body, columns=[c for c, _ in columns], show="headings", height=height)
        for key, heading in columns:
            tree.heading(key, text=heading)
            tree.column(key, width=widths.get(key, 110), anchor="w", stretch=True)
        scroll = ttk.Scrollbar(body, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        tree.tag_configure("odd", background=PANEL)
        tree.tag_configure("even", background=PANEL_ALT)
        for name, color in SEV_COLOR.items():
            tree.tag_configure(name, foreground=color)
        return tree, outer

    def _kpi_card(self, parent, label: str, icon_kind: str, badge_bg: str, accent_hex: str) -> tk.Frame:
        """Create a TippingPoint-inspired KPI card with a colored left icon tile."""
        outer = tk.Frame(parent, bg=BORDER)
        inner = tk.Frame(outer, bg=PANEL)
        inner.pack(fill="both", expand=True, padx=1, pady=1)

        # Thin top accent bar for visual distinction
        tk.Frame(inner, bg=accent_hex, height=3).pack(fill="x")

        row = tk.Frame(inner, bg=PANEL)
        row.pack(fill="both", expand=True, padx=15, pady=13)

        icon = make_kpi_badge(icon_kind, badge_bg, size=46)
        self._img_refs.append(icon)
        tk.Label(row, image=icon, bg=PANEL, bd=0).pack(side="left", padx=(0, 13))

        text_col = tk.Frame(row, bg=PANEL)
        text_col.pack(side="left", fill="both", expand=True)
        tk.Label(text_col, text=label.upper(), bg=PANEL, fg=MUTED,
                 font=(self.head_family, 9, "bold"), anchor="w").pack(anchor="w", pady=(1, 2))
        value = tk.Label(text_col, text="—", bg=PANEL, fg=INK,
                         font=(self.head_family, 23, "bold"), anchor="w")
        value.pack(anchor="w")
        note = tk.Label(text_col, text="", bg=PANEL, fg=DIM,
                        font=("Segoe UI", 10), anchor="w")
        note.pack(anchor="w", pady=(2, 0))

        outer.value = value  # type: ignore[attr-defined]
        outer.note = note  # type: ignore[attr-defined]
        return outer

    # ---------- header & navigation ----------
    def _build_header(self) -> None:
        head = tk.Frame(self, bg=TOPBAR, height=70)
        head.pack(fill="x")
        head.pack_propagate(False)

        left = tk.Frame(head, bg=TOPBAR)
        left.pack(side="left", padx=(20, 0), pady=10)

        shield = make_shield_icon(40)
        self._img_refs.append(shield)
        tk.Label(left, image=shield, bg=TOPBAR, bd=0).pack(side="left", padx=(0, 10))

        titles = tk.Frame(left, bg=TOPBAR)
        titles.pack(side="left")
        tk.Label(titles, text="IDS CONSOLE", bg=TOPBAR, fg=INK,
                 font=(self.head_family, 16, "bold")).pack(anchor="w")
        tk.Label(titles, text="NSL-KDD · RANDOM FOREST · KILL-CHAIN TELEMETRY",
                 bg=TOPBAR, fg=MUTED, font=(self.mono_family, 10)).pack(anchor="w")

        right = tk.Frame(head, bg=TOPBAR)
        right.pack(side="right", padx=(0, 20))

        # Status pills on the right (SolarWinds SEM / Darktrace style)
        self.hdr_live_pill = tk.Frame(right, bg="#16253b", cursor="hand2")
        self.hdr_live_pill.pack(side="right", padx=(8, 0))
        self.hdr_live_dot = tk.Label(self.hdr_live_pill, text="●", bg="#16253b", fg=DIM,
                                     font=("Segoe UI", 10), padx=8)
        self.hdr_live_dot.pack(side="left")
        self.hdr_live_txt = tk.Label(self.hdr_live_pill, text="CAPTURE STANDBY", bg="#16253b",
                                     fg=MUTED, font=(self.head_family, 9, "bold"), padx=7, pady=7)
        self.hdr_live_txt.pack(side="left", padx=(0, 6))
        for w in (self.hdr_live_pill, self.hdr_live_dot, self.hdr_live_txt):
            w.bind("<Button-1>", lambda _e: self._show_tab("live"))

        model_pill = tk.Frame(right, bg="#172338")
        model_pill.pack(side="right")
        tk.Label(
            model_pill, text="MODELS: RF BINARY · MULTI · MALWARE", bg="#172338", fg=ACCENT,
            font=(self.mono_family, 10, "bold"), padx=12, pady=7,
        ).pack()

        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")

    def _set_header_live_status(self, state: str) -> None:
        if state == "running":
            bg, dot_fg, txt_fg, text = "#0b3326", EMERALD_SOFT, EMERALD_SOFT, "LIVE MONITORING"
        elif state == "warning":
            bg, dot_fg, txt_fg, text = "#3a250b", AMBER, AMBER, "SETUP NEEDED"
        else:
            bg, dot_fg, txt_fg, text = "#16253b", DIM, MUTED, "CAPTURE STANDBY"
        self.hdr_live_pill.configure(bg=bg)
        self.hdr_live_dot.configure(bg=bg, fg=dot_fg)
        self.hdr_live_txt.configure(bg=bg, fg=txt_fg, text=text)

    def _build_tabs(self) -> None:
        shell = tk.Frame(self, bg=BG)
        shell.pack(fill="both", expand=True)

        rail = tk.Frame(shell, bg=SIDEBAR, width=220)
        rail.pack(side="left", fill="y")
        rail.pack_propagate(False)
        self._rail = rail
        self._nav: dict[str, tuple[tk.Frame, tk.Frame, tk.Label, tk.Label]] = {}

        tk.Frame(shell, bg=BORDER, width=1).pack(side="left", fill="y")

        body = tk.Frame(shell, bg=BG)
        body.pack(side="left", fill="both", expand=True, padx=20, pady=18)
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
        for key in pages:
            page = ttk.Frame(body, style="TFrame", padding=0)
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

        tk.Label(
            rail, text="WORKSPACE", bg=SIDEBAR, fg=DIM,
            font=(self.head_family, 9, "bold"), anchor="w",
        ).pack(fill="x", padx=18, pady=(18, 8))

        for key, title in pages.items():
            icon_on = make_nav_icon(key, ACCENT, 19)
            icon_off = make_nav_icon(key, MUTED, 19)
            self._img_refs.extend([icon_on, icon_off])
            self._nav_icons[key] = (icon_on, icon_off)

            item = tk.Frame(rail, bg=SIDEBAR, cursor="hand2")
            item.pack(fill="x", padx=10, pady=3)
            mark = tk.Frame(item, bg=SIDEBAR, width=4)
            mark.pack(side="left", fill="y")
            ico = tk.Label(item, image=icon_off, bg=SIDEBAR, padx=10, cursor="hand2")
            ico.pack(side="left")
            label = tk.Label(
                item, text=title, bg=SIDEBAR, fg=MUTED,
                font=("Segoe UI", 11), anchor="w", padx=5, pady=12, cursor="hand2",
            )
            label.pack(side="left", fill="x", expand=True)

            for w in (item, mark, ico, label):
                w.bind("<Button-1>", lambda _e, k=key: self._show_tab(k))
                w.bind("<Enter>", lambda _e, k=key: self._nav_hover(k, True))
                w.bind("<Leave>", lambda _e, k=key: self._nav_hover(k, False))
            self._nav[key] = (item, mark, ico, label)

        # Sidebar footer status box
        foot = tk.Frame(rail, bg=SIDEBAR)
        foot.pack(side="bottom", fill="x", padx=14, pady=14)
        box_border = tk.Frame(foot, bg=BORDER)
        box_border.pack(fill="x")
        box = tk.Frame(box_border, bg=PANEL)
        box.pack(fill="x", padx=1, pady=1)
        tk.Label(box, text="DATA SOURCES", bg=PANEL, fg=ACCENT,
                 font=(self.head_family, 9, "bold"), anchor="w").pack(anchor="w", padx=12, pady=(10, 4))
        tk.Label(box, text="alerts.db (read-only)\nlive_alerts.db (live)",
                 bg=PANEL, fg=MUTED, font=(self.mono_family, 10),
                 justify="left", anchor="w").pack(anchor="w", padx=12, pady=(0, 10))
        hint = tk.Label(foot, text="F1  Keyboard shortcuts", bg=SIDEBAR, fg=MUTED,
                        font=(self.mono_family, 10), anchor="w", cursor="hand2")
        hint.pack(fill="x", padx=4, pady=(8, 0))
        hint.bind("<Button-1>", lambda _e: self._show_shortcuts())

        self._show_tab("overview")

    def _nav_hover(self, key: str, entering: bool) -> None:
        if key == getattr(self, "current", None):
            return
        item, mark, ico, label = self._nav[key]
        bg = PANEL_HEAD if entering else SIDEBAR
        fg = FG if entering else MUTED
        item.configure(bg=bg)
        mark.configure(bg=bg)
        ico.configure(bg=bg)
        label.configure(bg=bg, fg=fg)

    def _show_tab(self, key: str) -> None:
        self.current = key
        for name, (item, mark, ico, label) in self._nav.items():
            on = name == key
            bg = ACCENT_BG if on else SIDEBAR
            icon_on, icon_off = self._nav_icons[name]
            item.configure(bg=bg)
            mark.configure(bg=ACCENT if on else bg)
            ico.configure(bg=bg, image=icon_on if on else icon_off)
            label.configure(
                bg=bg, fg=INK if on else MUTED,
                font=("Segoe UI", 11, "bold" if on else "normal"),
            )
        self.pages[key].tkraise()
        if key == "overview":
            self.load_overview()
        elif key == "alerts":
            self._fill_filter_options()
            self.load_alerts(getattr(self, "page", 1))
        elif key == "incidents":
            self.load_incidents()
        elif key == "live":
            was_loaded = self._blocked_loaded
            self._fill_interfaces()
            self._refresh_live_help()
            self.load_live()
            if was_loaded:
                self._refresh_blocked_async()
        tree = {
            "overview": getattr(self, "overview_tree", None),
            "alerts": getattr(self, "alerts_tree", None),
            "incidents": getattr(self, "incidents_tree", None),
            "predict": getattr(self, "predict_tree", None),
            "live": getattr(self, "live_tree", None),
        }.get(key)
        if tree is not None:
            try:
                tree.focus_set()
            except tk.TclError:
                pass

    # ---------- detail inspector builder ----------
    def _build_inspector(self, parent, title: str, fields: list[tuple[str, str]],
                         action_builder=None, compact: bool = False) -> dict:
        """Create a SolarWinds SEM-style right-hand Detail Inspector card."""
        outer, body = self._panel(parent, title=title)
        outer.configure(width=322)
        outer.pack_propagate(False)

        pad = tk.Frame(body, bg=PANEL)
        pad.pack(fill="both", expand=True, padx=15, pady=10 if compact else 14)

        badge_row = tk.Frame(pad, bg=PANEL)
        badge_row.pack(fill="x", pady=(0, 6 if compact else 8))
        badge = tk.Label(
            badge_row, text="SELECT A ROW", bg=PANEL_HEAD, fg=MUTED,
            font=(self.head_family, 9, "bold"), padx=11, pady=5,
        )
        badge.pack(side="left")
        score_txt = tk.Label(
            badge_row, text="", bg=PANEL, fg=INK,
            font=(self.mono_family, 12, "bold"),
        )
        score_txt.pack(side="right")

        # Visual threat score bar
        meter_bg = tk.Frame(pad, bg=PANEL_HEAD, height=8)
        meter_bg.pack(fill="x", pady=(0, 7 if compact else 10))
        meter_bg.pack_propagate(False)
        meter_fill = tk.Frame(meter_bg, bg=ACCENT, height=8, width=0)
        meter_fill.place(x=0, y=0, relheight=1.0, relwidth=0.0)

        tk.Frame(pad, bg=BORDER, height=1).pack(fill="x", pady=(0, 6 if compact else 8))

        # The action bar is packed to the bottom first, so it stays visible
        # when the window is short and the field list grows.
        if action_builder is not None:
            action_host = tk.Frame(pad, bg=PANEL)
            action_host.pack(side="bottom", fill="x")
            tk.Frame(action_host, bg=BORDER, height=1).pack(fill="x", pady=(6, 7))
            action_builder(action_host)

        labels: dict[str, tk.Label] = {}
        grid = tk.Frame(pad, bg=PANEL)
        grid.pack(fill="both", expand=True)
        if compact:
            # One line per field, so the extra class and malware fields fit
            # above the action bar on a short screen.
            grid.columnconfigure(0, minsize=118)
            grid.columnconfigure(1, weight=1)
            for i, (key, label) in enumerate(fields):
                tk.Label(grid, text=label.upper(), bg=PANEL, fg=DIM,
                         font=(self.head_family, 7, "bold"), anchor="w",
                         justify="left").grid(row=i, column=0, sticky="w", pady=2)
                val = tk.Label(grid, text="—", bg=PANEL, fg=FG,
                               font=(self.mono_family, 10),
                               anchor="w", justify="left", wraplength=165)
                val.grid(row=i, column=1, sticky="w", pady=2)
                labels[key] = val
        else:
            for key, label in fields:
                row = tk.Frame(grid, bg=PANEL)
                row.pack(fill="x", pady=5)
                tk.Label(row, text=label.upper(), bg=PANEL, fg=DIM,
                         font=(self.head_family, 7, "bold"), anchor="w").pack(anchor="w")
                val = tk.Label(row, text="—", bg=PANEL, fg=FG,
                               font=(self.mono_family, 10),
                               anchor="w", justify="left", wraplength=282)
                val.pack(anchor="w")
                labels[key] = val

        return {
            "outer": outer,
            "badge": badge,
            "score_txt": score_txt,
            "meter": meter_fill,
            "fields": labels,
        }

    def _update_inspector(self, insp: dict, badge_text: str, sev_key: str,
                          score_val: float | None, score_label: str,
                          values: dict[str, str]) -> None:
        fg = SEV_COLOR.get(sev_key, MUTED)
        bg = SEV_BADGE_BG.get(sev_key, PANEL_HEAD)
        insp["badge"].configure(text=badge_text.upper(), fg=fg, bg=bg)
        insp["score_txt"].configure(text=score_label, fg=fg if score_val is not None else MUTED)
        frac = min(max(float(score_val or 0.0), 0.0), 1.0)
        insp["meter"].configure(bg=fg)
        insp["meter"].place(x=0, y=0, relheight=1.0, relwidth=frac)
        for k, lbl in insp["fields"].items():
            lbl.configure(text=values.get(k, "—"))

    # ---------- overview ----------
    def _build_overview(self) -> None:
        root = self.tab_overview

        cards = ttk.Frame(root)
        cards.pack(fill="x")
        self.card_alerts = self._kpi_card(cards, "IDS alerts", "alerts", ACCENT_DARK, ACCENT)
        self.card_attacks = self._kpi_card(cards, "Attack detections", "attacks", "#dc2626", CRIMSON)
        self.card_malware = self._kpi_card(cards, "Malware samples", "malware", "#7c3aed", VIOLET)
        self.card_incidents = self._kpi_card(cards, "Correlated incidents", "incidents", "#059669", EMERALD)
        for i, card in enumerate(
            (self.card_alerts, self.card_attacks, self.card_malware, self.card_incidents)
        ):
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 14, 0))
            cards.columnconfigure(i, weight=1)

        # Charts row (Suricata + Stealthwatch inspired)
        charts = ttk.Frame(root)
        charts.pack(fill="x", pady=(16, 0))
        charts.columnconfigure(0, weight=18)
        charts.columnconfigure(1, weight=11)
        charts.columnconfigure(2, weight=12)

        self.timeline_canvas, self.timeline_panel = self._chart_panel(
            charts, "Alerts over time", 0, (0, 10), height=170
        )
        self.timeline_data: list[tuple[str, int]] = []
        self.timeline_canvas.bind("<Configure>", lambda _e: self._schedule_chart("timeline", self._draw_timeline))

        self.donut_canvas, self.donut_panel = self._chart_panel(
            charts, "Severity distribution", 1, (0, 10), height=170
        )
        self.donut_data: list[dict] = []
        self.donut_canvas.bind("<Configure>", lambda _e: self._schedule_chart("donut", self._draw_donut))

        self.stage_canvas, self.stage_panel = self._chart_panel(
            charts, "Kill-chain stages", 2, (0, 0), height=170
        )
        self.stage_data: list[dict] = []
        self.stage_canvas.bind("<Configure>", lambda _e: self._schedule_chart("stage", self._draw_stage_bars))

        self._chart_jobs: dict[str, str] = {}

        # Latest alerts table
        table_wrap = ttk.Frame(root)
        table_wrap.pack(fill="both", expand=True, pady=(16, 0))
        columns = [
            ("id", "ID"), ("ts", "Time"), ("src", "Source"), ("dst", "Target"),
            ("protocol", "Proto"), ("service", "Service"), ("stage", "Stage"),
            ("severity", "Severity"), ("score", "Score"),
        ]
        self.overview_tree, ov_panel = self._tree(
            table_wrap, columns,
            {"id": 50, "ts": 145, "src": 105, "dst": 105, "protocol": 55,
             "service": 90, "stage": 140, "severity": 80, "score": 65},
            height=7,
            title="Latest alerts (output/alerts.db)",
        )
        self.overview_tree.column("score", anchor="e")
        ov_panel.pack(fill="both", expand=True)

    def _chart_panel(self, parent, title: str, col: int, padx: tuple[int, int], height: int) -> tuple[tk.Canvas, tk.Frame]:
        outer, body = self._panel(parent, title=title)
        outer.grid(row=0, column=col, sticky="nsew", padx=padx)
        canvas = tk.Canvas(body, bg=PANEL, highlightthickness=0, bd=0, height=height)
        canvas.pack(fill="both", expand=True)
        canvas._photo = None  # type: ignore[attr-defined]
        return canvas, outer

    def _schedule_chart(self, key: str, fn) -> None:
        old = self._chart_jobs.pop(key, None)
        if old is not None:
            try:
                self.after_cancel(old)
            except Exception:
                pass
        self._chart_jobs[key] = self.after(30, fn)

    def _draw_timeline(self) -> None:
        c = self.timeline_canvas
        w = max(c.winfo_width(), 320)
        h = max(c.winfo_height(), 150)
        s = 2
        W, H = w * s, h * s
        im = Image.new("RGBA", (W, H), _mix_rgba(PANEL, 255))
        d = ImageDraw.Draw(im)

        pad_l, pad_r, pad_t, pad_b = 34, 14, 24, 22
        gw = max(w - pad_l - pad_r, 40)
        gh = max(h - pad_t - pad_b, 40)

        for i in range(4):
            gy = int((pad_t + gh * i / 3) * s)
            d.line([(pad_l * s, gy), ((pad_l + gw) * s, gy)], fill=_mix_rgba(BORDER, 190), width=2)

        pts_raw = self.timeline_data
        peak_text = ""
        first_t = ""
        last_t = ""
        vmax = 0
        if pts_raw:
            vals = [v for _, v in pts_raw]
            vmax = max(vals) or 1
            n = len(vals)
            coords = []
            for idx, v in enumerate(vals):
                px = (pad_l + gw * idx / max(n - 1, 1)) * s
                py = (pad_t + gh - gh * 0.90 * v / vmax) * s
                coords.append((px, py))

            poly = [(pad_l * s, (pad_t + gh) * s)] + coords + [((pad_l + gw) * s, (pad_t + gh) * s)]
            d.polygon(poly, fill=_mix_rgba(ACCENT, 48))

            if len(coords) >= 2:
                d.line(coords, fill=_mix_rgba(ACCENT, 255), width=4, joint="curve")

            peak_i = vals.index(vmax)
            px, py = coords[peak_i]
            d.ellipse([px - 7, py - 7, px + 7, py + 7], fill=_mix_rgba(EMERALD_SOFT, 255),
                      outline=_mix_rgba(PANEL, 255), width=2)
            first_t = pts_raw[0][0].replace("T", " ") + ":00"
            last_t = pts_raw[-1][0].replace("T", " ") + ":00"
            peak_t = pts_raw[peak_i][0].replace("T", " ") + ":00"
            peak_text = f"Peak {vmax}/hr @ {peak_t}"

        photo = ImageTk.PhotoImage(im.resize((w, h), Image.Resampling.LANCZOS))
        c.delete("all")
        c.create_image(0, 0, anchor="nw", image=photo)
        c._photo = photo  # type: ignore[attr-defined]
        if pts_raw:
            c.create_text(pad_l - 6, pad_t + 2, text=str(vmax), anchor="e", fill=DIM, font=(self.mono_family, 10))
            c.create_text(pad_l - 6, pad_t + gh, text="0", anchor="e", fill=DIM, font=(self.mono_family, 10))
            c.create_text(w - pad_r, 8, text=peak_text, anchor="ne", fill=EMERALD_SOFT, font=(self.mono_family, 10, "bold"))
            c.create_text(pad_l, h - 6, text=first_t, anchor="sw", fill=DIM, font=(self.mono_family, 10))
            c.create_text(w - pad_r, h - 6, text=last_t, anchor="se", fill=DIM, font=(self.mono_family, 10))

    def _draw_donut(self) -> None:
        c = self.donut_canvas
        w = max(c.winfo_width(), 220)
        h = max(c.winfo_height(), 150)
        s = 2
        W, H = w * s, h * s
        im = Image.new("RGBA", (W, H), _mix_rgba(PANEL, 255))
        d = ImageDraw.Draw(im)

        items = self.donut_data
        total = sum(x["count"] for x in items)
        denom = total or 1
        diameter = min(int(H * 0.74), int(W * 0.46))
        cx = int(W * 0.28)
        cy = H // 2
        r = diameter // 2
        box = [cx - r, cy - r, cx + r, cy + r]

        start = -90.0
        for item in items:
            frac = item["count"] / denom
            sweep = max(frac * 360.0, 2.0 if item["count"] else 0.0)
            col = _mix_rgba(SEV_COLOR.get(item["label"].lower(), ACCENT), 255)
            d.pieslice(box, start=start, end=start + sweep, fill=col,
                       outline=_mix_rgba(PANEL, 255), width=4)
            start += sweep

        ir = int(r * 0.60)
        d.ellipse([cx - ir, cy - ir, cx + ir, cy + ir], fill=_mix_rgba(PANEL, 255))

        photo = ImageTk.PhotoImage(im.resize((w, h), Image.Resampling.LANCZOS))
        c.delete("all")
        c.create_image(0, 0, anchor="nw", image=photo)
        c._photo = photo  # type: ignore[attr-defined]

        cx1, cy1 = cx / s, cy / s
        c.create_text(cx1, cy1 - 6, text=f"{total:,}", fill=INK, font=(self.head_family, 13, "bold"))
        c.create_text(cx1, cy1 + 9, text="ALERTS", fill=DIM, font=(self.head_family, 7, "bold"))

        leg_x = int(w * 0.56)
        row_h = 22
        top_y = max((h - len(items) * row_h) // 2 + 9, 14)
        for i, item in enumerate(items):
            y = top_y + i * row_h
            col = SEV_COLOR.get(item["label"].lower(), ACCENT)
            c.create_rectangle(leg_x, y - 4, leg_x + 8, y + 4, fill=col, outline="")
            c.create_text(leg_x + 14, y, text=str(item["label"]), anchor="w", fill=FG, font=("Segoe UI", 10))
            c.create_text(w - 14, y, text=f"{item['count']:,}", anchor="e", fill=MUTED, font=(self.mono_family, 10))

    def _draw_stage_bars(self) -> None:
        c = self.stage_canvas
        w = max(c.winfo_width(), 220)
        h = max(c.winfo_height(), 150)
        s = 2
        W, H = w * s, h * s
        im = Image.new("RGBA", (W, H), _mix_rgba(PANEL, 255))
        d = ImageDraw.Draw(im)

        items = self.stage_data[:5]
        top = max((x["count"] for x in items), default=0) or 1
        pad_x = 12
        bar_w = max(w - pad_x * 2, 40)
        n = max(len(items), 1)
        row_step = (h - 20) / n

        for i, item in enumerate(items):
            y_bar = int((12 + i * row_step + 15) * s)
            y_bar2 = y_bar + 12
            d.rounded_rectangle([pad_x * s, y_bar, (pad_x + bar_w) * s, y_bar2], radius=6,
                                fill=_mix_rgba(PANEL_HEAD, 255))
            fw = max(int(bar_w * s * item["count"] / top), 10)
            col = STAGE_COLORS[i % len(STAGE_COLORS)]
            d.rounded_rectangle([pad_x * s, y_bar, pad_x * s + fw, y_bar2], radius=6,
                                fill=_mix_rgba(col, 255))

        photo = ImageTk.PhotoImage(im.resize((w, h), Image.Resampling.LANCZOS))
        c.delete("all")
        c.create_image(0, 0, anchor="nw", image=photo)
        c._photo = photo  # type: ignore[attr-defined]

        for i, item in enumerate(items):
            y_txt = 12 + i * row_step + 6
            c.create_text(pad_x, y_txt, text=str(item["label"]), anchor="w", fill=FG, font=("Segoe UI", 10))
            c.create_text(w - pad_x, y_txt, text=f"{item['count']:,}", anchor="e", fill=MUTED, font=(self.mono_family, 10))

    def load_overview(self) -> None:
        if not DB_PATH.exists():
            return
        alerts = one("SELECT COUNT(*) FROM ids_alerts")
        attacks = one("SELECT COUNT(*) FROM ids_alerts WHERE prediction = 'attack'")
        malware = one("SELECT COUNT(*) FROM malware_samples")
        incidents = one("SELECT COUNT(*) FROM correlated_incidents")
        window = query("SELECT MIN(ts) AS a, MAX(ts) AS b FROM ids_alerts")[0]

        self.card_alerts.value.config(text=f"{alerts:,}")
        self.card_alerts.note.config(text=f"{str(window['a'])[:10]} to {str(window['b'])[:10]}")
        self.card_attacks.value.config(text=f"{attacks:,}")
        self.card_attacks.note.config(
            text=f"{(100 * attacks / alerts) if alerts else 0:.1f}% of alerts"
        )
        self.card_malware.value.config(text=f"{malware:,}")
        self.card_malware.note.config(text="TUANDROMD RF classifier")
        self.card_incidents.value.config(text=f"{incidents:,}")
        self.card_incidents.note.config(text="Alert + malware pairing")

        # Aggregate timeline into ~48 buckets so curve looks smooth and clean
        raw_hours = query(
            "SELECT substr(ts, 1, 13) AS hr, COUNT(*) AS c "
            "FROM ids_alerts GROUP BY hr ORDER BY hr"
        )
        if len(raw_hours) > 64:
            step = max(len(raw_hours) // 48, 1)
            self.timeline_data = [
                (raw_hours[i]["hr"], sum(r["c"] for r in raw_hours[i:i + step]) // len(raw_hours[i:i + step]))
                for i in range(0, len(raw_hours), step)
            ]
        else:
            self.timeline_data = [(r["hr"], r["c"]) for r in raw_hours]

        self.donut_data = [
            {"label": r["label"], "count": r["count"]}
            for r in query(
                "SELECT severity AS label, COUNT(*) AS count FROM ids_alerts "
                "GROUP BY severity ORDER BY count DESC"
            )
        ]
        self.stage_data = [
            {"label": r["label"], "count": r["count"]}
            for r in query(
                "SELECT stage AS label, COUNT(*) AS count FROM ids_alerts "
                "GROUP BY stage ORDER BY count DESC"
            )
        ]

        self._draw_timeline()
        self._draw_donut()
        self._draw_stage_bars()

        self.overview_tree.delete(*self.overview_tree.get_children())
        for idx, r in enumerate(query("SELECT * FROM ids_alerts ORDER BY id DESC LIMIT 8")):
            self.overview_tree.insert(
                "", "end",
                values=(r["id"], r["ts"], r["src"], r["dst"], r["protocol"],
                        r["service"], r["stage"], r["severity"], r["score"]),
                tags=(r["severity"], "even" if idx % 2 else "odd"),
            )

    # ---------- alerts ----------
    def _build_alerts(self) -> None:
        root = self.tab_alerts

        f_outer, f_body = self._panel(root, title="Alert log filter")
        f_outer.pack(fill="x", pady=(0, 10))
        bar = tk.Frame(f_body, bg=PANEL)
        bar.pack(fill="x", padx=15, pady=12)

        tk.Label(bar, text="Severity", bg=PANEL, fg=MUTED, font=("Segoe UI", 10)).pack(side="left", padx=(0, 6))
        self.f_severity = ttk.Combobox(bar, width=10, state="readonly", values=["Any"])
        self.f_severity.set("Any")
        self.f_severity.pack(side="left", padx=(0, 12))

        tk.Label(bar, text="Stage", bg=PANEL, fg=MUTED, font=("Segoe UI", 10)).pack(side="left", padx=(0, 6))
        self.f_stage = ttk.Combobox(bar, width=16, state="readonly", values=["Any"])
        self.f_stage.set("Any")
        self.f_stage.pack(side="left", padx=(0, 12))

        tk.Label(bar, text="Search", bg=PANEL, fg=MUTED, font=("Segoe UI", 10)).pack(side="left", padx=(0, 6))
        self.f_search = ttk.Entry(bar, width=22)
        self.f_search.pack(side="left", padx=(0, 10))
        self.f_search.bind("<Return>", lambda _e: self.load_alerts(1))

        ttk.Button(bar, text="Apply", style="Accent.TButton",
                   command=lambda: self.load_alerts(1)).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="Reset", command=self.reset_filters).pack(side="left")

        split = tk.Frame(root, bg=BG)
        split.pack(fill="both", expand=True)

        # Pack the fixed-width inspector first so wide tables never squeeze it.
        self.alert_inspector = self._build_inspector(
            split,
            "Alert detail",
            [
                ("id_ts", "Alert ID / Timestamp"),
                ("src", "Source IP"),
                ("dst", "Destination IP"),
                ("proto_srv", "Protocol / Service"),
                ("flag", "TCP Flag"),
                ("stage", "Kill-Chain Stage"),
                ("prediction", "Model Verdict"),
            ],
        )
        self.alert_inspector["outer"].pack(side="right", fill="y", padx=(16, 0))

        left = tk.Frame(split, bg=BG)
        left.pack(side="left", fill="both", expand=True)

        def build_alerts_count(head: tk.Frame) -> None:
            self.alerts_count = tk.Label(
                head, text="", bg=PANEL_HEAD, fg=ACCENT,
                font=(self.mono_family, 9, "bold"), padx=12,
            )
            self.alerts_count.pack(side="right", fill="y")

        columns = [
            ("id", "ID"), ("ts", "Time"), ("src", "Source"), ("dst", "Target"),
            ("protocol", "Proto"), ("service", "Service"), ("flag", "Flag"),
            ("stage", "Stage"), ("severity", "Severity"), ("score", "Score"),
        ]
        self.alerts_tree, tree_panel = self._tree(
            left, columns,
            {"id": 44, "ts": 126, "src": 82, "dst": 82, "protocol": 44,
             "service": 66, "flag": 44, "stage": 108, "severity": 66, "score": 50},
            height=16,
            title="IDS alert stream",
            right_widget_fn=build_alerts_count,
        )
        self.alerts_tree.column("score", anchor="e")
        self.alerts_tree.bind("<<TreeviewSelect>>", self._on_alert_select)
        tree_panel.pack(fill="both", expand=True)

        pager = tk.Frame(left, bg=BG)
        pager.pack(fill="x", pady=(11, 0))
        self.btn_prev = ttk.Button(pager, text="Previous", command=lambda: self.load_alerts(self.page - 1))
        self.btn_prev.pack(side="left")
        self.page_label = tk.Label(pager, text="", bg=BG, fg=MUTED, font=(self.mono_family, 10))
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
        self._alert_rows = {}
        first_iid = None
        for idx, r in enumerate(rows):
            iid = self.alerts_tree.insert(
                "", "end",
                values=(r["id"], r["ts"], r["src"], r["dst"], r["protocol"], r["service"],
                        r["flag"], r["stage"], r["severity"], r["score"]),
                tags=(r["severity"], "even" if idx % 2 else "odd"),
            )
            self._alert_rows[iid] = dict(r)
            if first_iid is None:
                first_iid = iid
        if first_iid is not None:
            self.alerts_tree.selection_set(first_iid)
            self._on_alert_select()
        else:
            self._update_inspector(self.alert_inspector, "NO MATCH", "info", None, "", {})

        self.alerts_count.config(text=f"{total:,} alerts match")
        self.page_label.config(text=f"Page {page} of {self.pages_count}")
        self.btn_prev.state(["!disabled"] if page > 1 else ["disabled"])
        self.btn_next.state(["!disabled"] if page < pages else ["disabled"])

    def _on_alert_select(self, _event=None) -> None:
        sel = self.alerts_tree.selection()
        if not sel:
            return
        r = self._alert_rows.get(sel[0])
        if not r:
            return
        sev = str(r.get("severity") or "info")
        score = float(r.get("score") or 0.0)
        ts_clean = str(r.get("ts") or "").replace("T", " ")
        self._update_inspector(
            self.alert_inspector,
            sev,
            sev,
            score,
            f"SCORE {score:.3f}",
            {
                "id_ts": f"#{r.get('id')}  ·  {ts_clean}",
                "src": str(r.get("src") or "—"),
                "dst": str(r.get("dst") or "—"),
                "proto_srv": f"{r.get('protocol')} / {r.get('service')}",
                "flag": str(r.get("flag") or "—"),
                "stage": str(r.get("stage") or "—"),
                "prediction": str(r.get("prediction") or "—"),
            },
        )

    # ---------- incidents ----------
    def _build_incidents(self) -> None:
        root = self.tab_incidents

        banner_outer, banner_body = self._panel(root)
        banner_outer.pack(fill="x", pady=(0, 12))
        b_row = tk.Frame(banner_body, bg=PANEL)
        b_row.pack(fill="x", padx=12, pady=9)
        tk.Label(
            b_row,
            text="Correlated incidents pair an IDS network alert with a TUANDROMD malware verdict. "
                 "Risk score combines alert severity and malware probability.",
            bg=PANEL, fg=MUTED, font=("Segoe UI", 10),
        ).pack(side="left")
        self.inc_count_lbl = tk.Label(b_row, text="", bg=PANEL, fg=EMERALD_SOFT,
                                      font=(self.mono_family, 10, "bold"))
        self.inc_count_lbl.pack(side="right")

        split = tk.Frame(root, bg=BG)
        split.pack(fill="both", expand=True)

        self.incident_inspector = self._build_inspector(
            split,
            "Incident detail",
            [
                ("id_ts", "Incident # / Alert Time"),
                ("endpoints", "Source -> Target"),
                ("stage", "Kill-Chain Stage"),
                ("sample", "Malware Sample"),
                ("prob", "Malware Probability"),
                ("note", "Correlation Note"),
            ],
        )
        self.incident_inspector["outer"].pack(side="right", fill="y", padx=(16, 0))

        left = tk.Frame(split, bg=BG)
        left.pack(side="left", fill="both", expand=True)

        columns = [
            ("id", "#"), ("ts", "Alert time"), ("src", "Source"), ("dst", "Target"),
            ("stage", "Stage"), ("severity", "Severity"), ("sample", "Sample"),
            ("prob", "P(malware)"), ("risk", "Risk"),
        ]
        self.incidents_tree, tree_panel = self._tree(
            left, columns,
            {"id": 40, "ts": 128, "src": 82, "dst": 82, "stage": 108,
             "severity": 68, "sample": 78, "prob": 72, "risk": 48},
            height=18,
            title="Correlated incidents",
        )
        self.incidents_tree.column("prob", anchor="e")
        self.incidents_tree.column("risk", anchor="e")
        self.incidents_tree.bind("<<TreeviewSelect>>", self._on_incident_select)
        tree_panel.pack(fill="both", expand=True)

    def load_incidents(self) -> None:
        if not DB_PATH.exists():
            return
        rows = query(
            "SELECT c.id, c.risk_score, c.note, a.ts, a.src, a.dst, a.stage, a.severity, "
            "m.sample_id, m.probability "
            "FROM correlated_incidents c "
            "LEFT JOIN ids_alerts a ON a.id = c.alert_id "
            "LEFT JOIN malware_samples m ON m.id = c.malware_id "
            "ORDER BY c.risk_score DESC, c.id LIMIT 1000"
        )
        self.incidents_tree.delete(*self.incidents_tree.get_children())
        self._incident_rows = {}
        first_iid = None
        for idx, r in enumerate(rows):
            iid = self.incidents_tree.insert(
                "", "end",
                values=(r["id"], r["ts"], r["src"], r["dst"], r["stage"],
                        r["severity"], r["sample_id"], r["probability"], r["risk_score"]),
                tags=(r["severity"] or "info", "even" if idx % 2 else "odd"),
            )
            self._incident_rows[iid] = dict(r)
            if first_iid is None:
                first_iid = iid
        self.inc_count_lbl.config(text=f"{len(rows):,} incidents")
        if first_iid is not None:
            self.incidents_tree.selection_set(first_iid)
            self._on_incident_select()
        else:
            self._update_inspector(self.incident_inspector, "NO INCIDENTS", "info", None, "", {})

    def _on_incident_select(self, _event=None) -> None:
        sel = self.incidents_tree.selection()
        if not sel:
            return
        r = self._incident_rows.get(sel[0])
        if not r:
            return
        sev = str(r.get("severity") or "info")
        risk = float(r.get("risk_score") or 0.0)
        # Normalize risk_score (typically 0..3) onto the meter bar
        norm = min(risk / 3.0, 1.0)
        ts_clean = str(r.get("ts") or "").replace("T", " ")
        self._update_inspector(
            self.incident_inspector,
            sev,
            sev,
            norm,
            f"RISK {risk:.2f}",
            {
                "id_ts": f"#{r.get('id')}  ·  {ts_clean}",
                "endpoints": f"{r.get('src')} -> {r.get('dst')}",
                "stage": str(r.get("stage") or "—"),
                "sample": str(r.get("sample_id") or "—"),
                "prob": f"{float(r.get('probability') or 0.0):.4f}",
                "note": str(r.get("note") or "—"),
            },
        )

    # ---------- predict ----------
    def _build_predict(self) -> None:
        root = self.tab_predict

        top_outer, top_body = self._panel(root, title="Batch CSV inference")
        top_outer.pack(fill="x", pady=(0, 12))
        bar = tk.Frame(top_body, bg=PANEL)
        bar.pack(fill="x", padx=15, pady=13)

        self.predict_button = ttk.Button(
            bar, text="Choose CSV and predict…", style="Accent.TButton", command=self.run_predict
        )
        self.predict_button.pack(side="left")
        self.predict_status = tk.Label(bar, text="No file selected. Needs 41 NSL-KDD feature columns.",
                                       bg=PANEL, fg=MUTED, font=("Segoe UI", 10))
        self.predict_status.pack(side="left", padx=14)

        self.summary = ttk.Frame(root)
        self.summary.pack(fill="x", pady=(0, 12))
        self._render_predict_summary(0, 0, 0, 0.0, empty=True)

        split = tk.Frame(root, bg=BG)
        split.pack(fill="both", expand=True)

        self.predict_inspector = self._build_inspector(
            split,
            "Row detail",
            [
                ("row", "CSV Row"),
                ("prediction", "Prediction"),
                ("protocol", "Protocol"),
                ("service", "Service"),
                ("flag", "TCP Flag"),
                ("bytes", "Bytes (Src / Dst)"),
            ],
        )
        self.predict_inspector["outer"].pack(side="right", fill="y", padx=(16, 0))

        left = tk.Frame(split, bg=BG)
        left.pack(side="left", fill="both", expand=True)

        columns = [("row", "Row"), ("prediction", "Prediction"), ("score", "Score"),
                   ("severity", "Severity"), ("protocol_type", "Protocol"),
                   ("service", "Service"), ("flag", "Flag")]
        self.predict_tree, tree_panel = self._tree(
            left, columns,
            {"row": 50, "prediction": 90, "score": 72, "severity": 84,
             "protocol_type": 78, "service": 100, "flag": 68},
            height=13,
            title="Scored CSV preview (first 100 rows)",
        )
        self.predict_tree.column("score", anchor="e")
        self.predict_tree.bind("<<TreeviewSelect>>", self._on_predict_select)
        tree_panel.pack(fill="both", expand=True)

    def _render_predict_summary(self, total: int, attacks: int, high: int,
                                mean_score: float, empty: bool = False) -> None:
        for child in self.summary.winfo_children():
            child.destroy()
        items = (
            ("Rows scored", "—" if empty else f"{total:,}", "rows", ACCENT_DARK, ACCENT, "input CSV"),
            ("Predicted attack", "—" if empty else f"{attacks:,}", "attacks", "#dc2626", CRIMSON, "binary RF model"),
            ("High or critical", "—" if empty else f"{high:,}", "alerts", "#d97706", AMBER, "score >= 0.70"),
            ("Mean attack score", "—" if empty else f"{mean_score:.4f}", "normal", "#059669", EMERALD, "0.00 to 1.00"),
        )
        for i, (label, text, icon_kind, badge_bg, accent_hex, note) in enumerate(items):
            card = self._kpi_card(self.summary, label, icon_kind, badge_bg, accent_hex)
            card.value.config(text=text)
            card.note.config(text=note)
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 14, 0))
            self.summary.columnconfigure(i, weight=1)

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
        self._predict_path = path
        self._score_predict(path)

    def _score_predict(self, path: str) -> None:
        if not MODEL_PATH.exists():
            messagebox.showerror("No model", "output/ids_binary.joblib was not found.")
            return

        # Score in a background thread so a big CSV does not freeze the window.
        # _score_seq drops the result of an older run when a new one starts.
        self._score_seq += 1
        token = self._score_seq
        self.predict_status.config(text="Scoring…", fg=ACCENT)
        box: queue.Queue = queue.Queue(maxsize=1)
        threading.Thread(
            target=self._score_worker, args=(path, box), daemon=True
        ).start()
        self.after(50, self._poll_score, token, box)

    def _score_worker(self, path: str, box: "queue.Queue") -> None:
        """Read one CSV and score it with the binary model (worker thread)."""
        try:
            import pandas as pd

            df = pd.read_csv(path)
        except Exception as exc:
            box.put(("read_error", str(exc)))
            return

        missing = [c for c in FEATURES if c not in df.columns]
        if missing:
            box.put(("missing", missing))
            return
        if df.empty:
            box.put(("empty", None))
            return

        try:
            model = self._get_model()
            classes = list(model.classes_)
            # The score column must come from the real "attack" class. Without
            # this check, proba[:, -1] would silently use another class.
            if "attack" not in classes:
                box.put(("no_attack", classes))
                return
            idx = classes.index("attack")
            X = df[FEATURES]
            pred = model.predict(X)
            proba = model.predict_proba(X)
            scores = [float(s) for s in proba[:, idx]]
        except Exception as exc:
            box.put(("score_error", str(exc)))
            return
        box.put(("ok", {"df": df, "pred": pred, "scores": scores, "path": path}))

    def _poll_score(self, token: int, box: "queue.Queue") -> None:
        if token != self._score_seq:
            return
        try:
            kind, payload = box.get_nowait()
        except queue.Empty:
            self.after(50, self._poll_score, token, box)
            return

        if kind == "read_error":
            self.predict_status.config(text="Cannot read the file.", fg=CRIMSON)
            messagebox.showerror("Cannot read the CSV", payload)
        elif kind == "missing":
            self.predict_status.config(text="Columns missing.", fg=CRIMSON)
            messagebox.showerror(
                "Columns missing",
                "The CSV needs these columns:\n" + ", ".join(payload[:10]),
            )
        elif kind == "empty":
            self.predict_status.config(text="Empty file.", fg=CRIMSON)
            messagebox.showerror("Empty file", "The CSV has no rows.")
        elif kind == "no_attack":
            self.predict_status.config(text="The model has no attack class.", fg=CRIMSON)
            messagebox.showerror(
                "Bad model",
                "output/ids_binary.joblib has no 'attack' class: " + ", ".join(str(c) for c in payload),
            )
        elif kind == "score_error":
            self.predict_status.config(text="Scoring failed.", fg=CRIMSON)
            messagebox.showerror("Scoring failed", payload)
        else:
            self._show_predict_result(payload)

    def _show_predict_result(self, data: dict) -> None:
        import pandas as pd

        df, pred, scores, path = data["df"], data["pred"], data["scores"], data["path"]
        severities = [severity_for(s) for s in scores]
        self.predict_tree.delete(*self.predict_tree.get_children())
        self._predict_rows = {}
        first_iid = None
        for i in range(min(len(df), PREVIEW_ROWS)):
            p = str(pred[i])
            sev = severities[i]
            tag = "normal" if p == "normal" else sev
            proto = str(df["protocol_type"].iat[i]) if "protocol_type" in df and not pd.isna(df["protocol_type"].iat[i]) else ""
            srv = str(df["service"].iat[i]) if "service" in df and not pd.isna(df["service"].iat[i]) else ""
            flg = str(df["flag"].iat[i]) if "flag" in df and not pd.isna(df["flag"].iat[i]) else ""
            sbytes = str(int(df["src_bytes"].iat[i])) if "src_bytes" in df and not pd.isna(df["src_bytes"].iat[i]) else "—"
            dbytes = str(int(df["dst_bytes"].iat[i])) if "dst_bytes" in df and not pd.isna(df["dst_bytes"].iat[i]) else "—"
            iid = self.predict_tree.insert(
                "", "end",
                values=(i + 1, p, f"{scores[i]:.4f}", sev, proto, srv, flg),
                tags=(tag, "even" if i % 2 else "odd"),
            )
            self._predict_rows[iid] = {
                "row": i + 1, "prediction": p, "score": scores[i], "severity": sev,
                "protocol": proto, "service": srv, "flag": flg,
                "bytes": f"{sbytes} / {dbytes}",
            }
            if first_iid is None:
                first_iid = iid

        if first_iid is not None:
            self.predict_tree.selection_set(first_iid)
            self._on_predict_select()

        attacks = sum(1 for p in pred if p == "attack")
        high = sum(1 for s in severities if s in ("high", "critical"))
        mean_score = sum(scores) / len(scores) if scores else 0.0
        self.predict_status.config(
            text=f"Scored {len(df):,} rows from {Path(path).name}", fg=EMERALD_SOFT
        )
        self._render_predict_summary(len(df), attacks, high, mean_score, empty=False)

    def _on_predict_select(self, _event=None) -> None:
        sel = self.predict_tree.selection()
        if not sel:
            return
        r = self._predict_rows.get(sel[0])
        if not r:
            return
        pred = r["prediction"]
        sev = "normal" if pred == "normal" else r["severity"]
        score = float(r["score"])
        self._update_inspector(
            self.predict_inspector,
            f"{pred} ({r['severity']})",
            sev,
            score,
            f"SCORE {score:.4f}",
            {
                "row": f"Row #{r['row']}",
                "prediction": pred,
                "protocol": r["protocol"] or "—",
                "service": r["service"] or "—",
                "flag": r["flag"] or "—",
                "bytes": r["bytes"],
            },
        )

    def _on_close(self) -> None:
        if self._live_job is not None:
            try:
                self.after_cancel(self._live_job)
            except Exception:
                pass
            self._live_job = None
        for job in getattr(self, "_chart_jobs", {}).values():
            try:
                self.after_cancel(job)
            except Exception:
                pass
        if self.capturer is not None:
            self.capturer.stop()
        self.destroy()

    # ---------- live capture ----------
    def _build_live(self) -> None:
        root = self.tab_live

        ctrl_outer, ctrl_body = self._panel(root, title="Live capture settings")
        ctrl_outer.pack(fill="x", pady=(0, 8))
        bar = tk.Frame(ctrl_body, bg=PANEL)
        bar.pack(fill="x", padx=15, pady=11)

        tk.Label(bar, text="Network card", bg=PANEL, fg=MUTED, font=("Segoe UI", 10)).pack(side="left", padx=(0, 8))
        self.live_iface = ttk.Combobox(bar, width=42, state="readonly", values=["Default card"])
        self.live_iface.set("Default card")
        self.live_iface.pack(side="left", padx=(0, 12))

        self.live_button = ttk.Button(
            bar, text="Start capture", style="LiveGo.TButton", command=self.toggle_live
        )
        self.live_button.pack(side="left", padx=(0, 12))
        self.live_state = tk.Label(bar, text="", bg=PANEL, fg=MUTED, font=(self.mono_family, 10))
        self.live_state.pack(side="left")

        self.live_help_box = ttk.Frame(root)
        help_outer, help_body = self._panel(self.live_help_box, title="Setup required for live capture")
        help_outer.pack(fill="x")
        help_text = tk.Text(
            help_body, height=8, bg=PANEL, fg=MUTED, relief="flat",
            wrap="word", font=(self.mono_family, 10), padx=12, pady=8,
        )
        help_text.insert("1.0", live_capture.INSTALL_HELP)
        help_text.config(state="disabled")
        help_text.pack(fill="x")

        cards = ttk.Frame(root)
        cards.pack(fill="x", pady=(0, 8))
        self.live_packets = self._kpi_card(cards, "Packets seen", "packets", ACCENT_DARK, ACCENT)
        self.live_flows = self._kpi_card(cards, "Flows scored", "flows", "#0891b2", "#06b6d4")
        self.live_attacks = self._kpi_card(cards, "Attack flows", "attacks", "#dc2626", CRIMSON)
        self.live_normal = self._kpi_card(cards, "Normal flows", "normal", "#059669", EMERALD)
        for i, card in enumerate(
            (self.live_packets, self.live_flows, self.live_attacks, self.live_normal)
        ):
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 14, 0))
            cards.columnconfigure(i, weight=1)
            card.note.config(text="this session")

        split = tk.Frame(root, bg=BG)
        split.pack(fill="both", expand=True)

        def build_live_actions(parent: tk.Frame) -> None:
            self.live_detail = tk.Label(
                parent, text="Select a flow to trace or block its address.",
                bg=PANEL, fg=MUTED, font=("Segoe UI", 9), anchor="w", justify="left", wraplength=282,
            )
            self.live_detail.pack(anchor="w", pady=(0, 6))

            grid = tk.Frame(parent, bg=PANEL)
            grid.pack(fill="x")
            grid.columnconfigure(0, weight=1)
            grid.columnconfigure(1, weight=1)

            self.btn_trace = ttk.Button(
                grid, text="Trace program", command=self._live_trace, state="disabled"
            )
            self.btn_trace.grid(row=0, column=0, sticky="ew", padx=(0, 4), pady=(0, 5))

            self.btn_report = ttk.Button(
                grid, text="Save PDF report", style="Accent.TButton", command=self._live_report
            )
            self.btn_report.grid(row=0, column=1, sticky="ew", padx=(4, 0), pady=(0, 5))

            self.btn_block = ttk.Button(
                grid, text="Block address", style="Signal.TButton",
                command=self._live_block, state="disabled",
            )
            self.btn_block.grid(row=1, column=0, sticky="ew", padx=(0, 4))

            self.btn_unblock = ttk.Button(
                grid, text="Unblock", command=self._live_unblock, state="disabled"
            )
            self.btn_unblock.grid(row=1, column=1, sticky="ew", padx=(4, 0))

        self.live_inspector = self._build_inspector(
            split,
            "Flow inspector & response",
            [
                ("src_ep", "Source : Port"),
                ("dst_ep", "Target : Port"),
                ("proto_srv", "Proto / Service / Flag"),
                ("class", "Attack Class"),
                ("malware", "Malware Hint"),
                ("fw", "Firewall Status"),
            ],
            action_builder=build_live_actions,
            compact=True,
        )
        self.live_inspector["outer"].pack(side="right", fill="y", padx=(16, 0))

        left = tk.Frame(split, bg=BG)
        left.pack(side="left", fill="both", expand=True)

        def build_live_note_header(head: tk.Frame) -> None:
            self.live_note = tk.Label(
                head, text="", bg=PANEL_HEAD, fg=MUTED,
                font=(self.mono_family, 9), padx=12,
            )
            self.live_note.pack(side="right", fill="y")

        columns = [
            ("id", "#"), ("ts", "Time"), ("src", "Source"), ("dst", "Target"),
            ("service", "Service"), ("flag", "Flag"), ("prediction", "Pred"),
            ("attack_type", "Class"), ("malware", "Malware"),
            ("severity", "Severity"), ("score", "Score"),
        ]
        self.live_tree, tree_panel = self._tree(
            left, columns,
            {"id": 30, "ts": 110, "src": 86, "dst": 86, "service": 58,
             "flag": 36, "prediction": 46, "attack_type": 50, "malware": 62,
             "severity": 54, "score": 44},
            height=11,
            title="Live flow stream",
            right_widget_fn=build_live_note_header,
        )
        self.live_tree.column("score", anchor="e")
        self.live_tree.bind("<<TreeviewSelect>>", self._live_select)
        tree_panel.pack(fill="both", expand=True)

        self._cards_frame = cards
        self._refresh_live_help()

    def _refresh_live_help(self) -> None:
        ok, message = live_capture.capture_ready()
        if ok:
            self.live_help_box.pack_forget()
        else:
            self.live_help_box.pack(fill="x", pady=(0, 10), before=self._cards_frame)
        if not (self.capturer and self.capturer.stats["running"]):
            self.live_state.config(text=message, fg=EMERALD_SOFT if ok else AMBER)
            self._set_header_live_status("idle" if ok else "warning")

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
        self.live_button.config(text="Stop capture", style="Signal.TButton")
        self.live_state.config(text="Listening…", fg=EMERALD_SOFT)
        self._set_header_live_status("running")
        self._poll_live()

    def _stop_live(self) -> None:
        if self.capturer is not None:
            self.capturer.stop()
        self.live_button.config(text="Start capture", style="LiveGo.TButton")
        if self._live_job is not None:
            self.after_cancel(self._live_job)
            self._live_job = None
        self.load_live()
        error = self.capturer.stats["error"] if self.capturer else ""
        self.live_state.config(
            text=f"Stopped. Problem: {error[:80]}" if error else "Stopped.",
            fg=CRIMSON if error else MUTED,
        )
        self._set_header_live_status("idle")

    def _poll_live(self) -> None:
        self._live_job = None
        if self.capturer is None:
            return
        stats = self.capturer.stats
        self._update_live_cards()
        if stats["error"]:
            self.live_state.config(text=f"Problem: {stats['error'][:80]}", fg=CRIMSON)
        elif stats["running"]:
            self.live_state.config(text="Listening on interface…", fg=EMERALD_SOFT)
        else:
            self.live_button.config(text="Start capture", style="LiveGo.TButton")
            self.live_state.config(text="Stopped.", fg=MUTED)
            self._set_header_live_status("idle")
        self.load_live()
        if stats["running"]:
            self._live_job = self.after(1000, self._poll_live)

    def _update_live_cards(self) -> None:
        """Show the session counters, or the saved attack count when idle."""
        stats = self.capturer.stats if self.capturer is not None else None
        if stats is not None and (stats["running"] or stats["packets"] or stats["flows"]):
            packets, flows = stats["packets"], stats["flows"]
            attacks, normal = stats["attacks"], stats["normal"]
            attack_note = "this session"
        else:
            packets = flows = normal = 0
            attacks = live_capture.live_total(LIVE_DB)
            attack_note = "saved in live_alerts.db"
        self.live_packets.value.config(text=f"{packets:,}")
        self.live_flows.value.config(text=f"{flows:,}")
        self.live_attacks.value.config(
            text=f"{attacks:,}", fg=CRIMSON if attacks > 0 else INK
        )
        self.live_normal.value.config(text=f"{normal:,}")
        self.live_packets.note.config(text="this session")
        self.live_flows.note.config(text="this session")
        self.live_attacks.note.config(text=attack_note)
        self.live_normal.note.config(text="this session")

    def load_live(self) -> None:
        if not self._live_db_ready:
            live_capture.ensure_live_db(LIVE_DB)
            self._live_db_ready = True
        if not self._blocked_loaded:
            self._refresh_blocked(refresh_ui=False)
        self._update_live_cards()
        if self.capturer is not None and self.capturer.stats["flows"]:
            rows = [dict(r) for r in self.capturer.recent_flows()]
            mode = "live"
        else:
            rows = [dict(r) for r in live_capture.live_alerts(LIVE_DB, limit=300)]
            mode = "saved"
        total = live_capture.live_total(LIVE_DB)
        signature = (mode, len(rows), rows[0].get("ts") if rows else "", total)
        if signature == getattr(self, "_live_signature", None):
            return
        self._live_signature = signature

        selected = self._selected_live_row()
        self.live_tree.delete(*self.live_tree.get_children())
        self._live_rows = {}
        first_iid = None
        reselected = False
        for i, r in enumerate(rows, 1):
            pred = str(r.get("prediction", "attack"))
            sev = str(r.get("severity") or "info")
            tag = "normal" if pred == "normal" else sev
            aclass = str(r.get("attack_type") or "—")
            mal = str(r.get("malware") or "—")
            if mode == "live":
                values = (i, r.get("ts", ""), r.get("src", ""), r.get("dst", ""),
                          r.get("service", ""), r.get("flag", ""), pred, aclass, mal,
                          sev, r.get("score", ""))
            else:
                values = (r.get("id", i), r.get("ts", ""), r.get("src", ""), r.get("dst", ""),
                          r.get("service", ""), r.get("flag", ""), pred, aclass, mal,
                          sev, r.get("score", ""))
            iid = self.live_tree.insert("", "end", values=values,
                                        tags=(tag, "even" if i % 2 else "odd"))
            self._live_rows[iid] = r
            if first_iid is None:
                first_iid = iid
            if selected and r.get("ts") == selected.get("ts") and r.get("dst") == selected.get("dst"):
                self.live_tree.selection_set(iid)
                reselected = True
        if not reselected and first_iid is not None:
            self.live_tree.selection_set(first_iid)
        self._live_select()

        self.live_note.config(
            text=f"{total:,} saved · output/live_alerts.db"
        )

    def _apply_blocked(self, ips: list[str], refresh_ui: bool = True) -> None:
        self._blocked = ips
        self._blocked_loaded = True
        if refresh_ui:
            self._live_select()

    def _refresh_blocked(self, refresh_ui: bool = True) -> None:
        self._blocked_seq += 1
        ok, ips = firewall_blocked_ips()
        if ok:
            self._apply_blocked(ips, refresh_ui=refresh_ui)
        else:
            self._blocked_loaded = True

    def _refresh_blocked_async(self) -> None:
        self._blocked_seq += 1
        token = self._blocked_seq

        def worker() -> None:
            ok, ips = firewall_blocked_ips()
            if ok:
                try:
                    self.after(0, lambda: self._finish_blocked_async(token, ips))
                except (tk.TclError, RuntimeError):
                    pass

        threading.Thread(target=worker, daemon=True).start()

    def _finish_blocked_async(self, token: int, ips: list[str]) -> None:
        if token != self._blocked_seq:
            return
        self._apply_blocked(ips, refresh_ui=True)

    # ---------- actions on one live flow ----------
    def _selected_live_row(self) -> dict | None:
        tree = getattr(self, "live_tree", None)
        if tree is None:
            return None
        picked = tree.selection()
        if not picked:
            return None
        return (getattr(self, "_live_rows", {}) or {}).get(picked[0])

    def _live_select(self, _event=None) -> None:
        row = self._selected_live_row()
        for button in (getattr(self, "btn_trace", None), getattr(self, "btn_block", None),
                       getattr(self, "btn_unblock", None)):
            if button is not None:
                button.config(state="normal" if row else "disabled")
        if row:
            pred = str(row.get("prediction", "attack"))
            sev = "normal" if pred == "normal" else str(row.get("severity") or "info")
            score = float(row.get("score") or 0.0)
            dst_ip = str(row.get("dst") or "")
            norm_ip = _valid_ip(dst_ip) or dst_ip
            fw = "BLOCKED by IDS" if norm_ip in self._blocked else "Not blocked"
            aclass = str(row.get("attack_type") or "")
            type_conf = float(row.get("type_conf") or 0.0)
            mal = str(row.get("malware") or "")
            mal_prob = float(row.get("malware_prob") or 0.0)
            class_txt = f"{aclass} · {type_conf:.2f}" if aclass else "—"
            mal_txt = f"{mal} · {mal_prob:.3f}" if mal else "—"
            self._update_inspector(
                self.live_inspector,
                f"{pred} ({row.get('severity', 'info')})",
                sev,
                score,
                f"SCORE {score:.3f}",
                {
                    "src_ep": f"{row.get('src', '?')}:{row.get('sport', '?')}",
                    "dst_ep": f"{dst_ip or '?'}:{row.get('dport', '?')}",
                    "proto_srv": f"{row.get('protocol', '—')} / {row.get('service', '—')}  ·  {row.get('flag', '—')}",
                    "class": class_txt,
                    "malware": mal_txt,
                    "fw": fw,
                },
            )
            self.live_detail.config(
                text=f"Target {dst_ip}:{row.get('dport', '?')}  ·  {pred}  ·  {aclass or '—'}  ·  score {score:.3f}",
                fg=SEV_COLOR.get(sev, MUTED),
            )
        else:
            self._update_inspector(
                self.live_inspector, "NO FLOW", "info", None, "", {}
            )
            self.live_detail.config(
                text="Select a flow to trace or block its address.", fg=MUTED
            )

    def _live_trace(self) -> None:
        row = self._selected_live_row()
        if not row:
            return
        port = row.get("dport") or row.get("sport") or 0
        text, error = find_local_process(str(row.get("dst")), int(port))
        if error:
            messagebox.showinfo("Trace program", error)
        else:
            messagebox.showinfo(
                "Trace program",
                f"This laptop talks to {row.get('dst')} with:\n\n{text}\n\n"
                "The name is the program that made the traffic.",
            )

    def _live_block(self) -> None:
        row = self._selected_live_row()
        if not row:
            return
        ip = str(row.get("dst") or "")
        if not ip:
            return
        ok = messagebox.askyesno(
            "Block this address?",
            f"Add a Windows Firewall rule that blocks all traffic to {ip}?\n\n"
            "This changes a Windows setting. You can undo it with Unblock.\n"
            "The app needs administrator rights for this.",
        )
        if not ok:
            return
        worked, message = firewall_block(ip)
        if worked:
            self._blocked_seq += 1
            clean_ip = _valid_ip(ip) or ip
            if clean_ip not in self._blocked:
                self._blocked.append(clean_ip)
            self._live_select()
            messagebox.showinfo("Blocked", f"Traffic to {ip} is now blocked.\n\n{message}")
        else:
            messagebox.showerror("Block failed", message)

    def _live_unblock(self) -> None:
        row = self._selected_live_row()
        ip = str((row or {}).get("dst") or "")
        if not ip:
            return
        worked, message = firewall_unblock(ip)
        if worked:
            self._blocked_seq += 1
            clean_ip = _valid_ip(ip) or ip
            if clean_ip in self._blocked:
                self._blocked.remove(clean_ip)
            self._live_select()
            messagebox.showinfo("Unblocked", message)
        else:
            self._refresh_blocked(refresh_ui=True)
            messagebox.showinfo("Nothing to undo", message)

    def _live_report(self) -> None:
        rows = list((getattr(self, "_live_rows", {}) or {}).values())
        if not rows:
            rows = [dict(r) for r in live_capture.live_alerts(LIVE_DB, limit=300)]
        stats = self.capturer.stats if self.capturer else {}
        written = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        interface = self.live_iface.get() if hasattr(self, "live_iface") else "default"
        start_dir = getattr(self, "_report_dir", None) or REPORT_DIR
        if not Path(start_dir).is_dir():
            start_dir = BASE
        chosen = filedialog.asksaveasfilename(
            title="Save live PDF report",
            initialdir=str(start_dir),
            initialfile=f"live_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
            defaultextension=".pdf",
            filetypes=[("PDF files", "*.pdf"), ("All files", "*.*")],
        )
        if not chosen:
            return
        path = Path(chosen)
        if path.suffix.lower() != ".pdf":
            path = path.with_suffix(".pdf")
        self._refresh_blocked(refresh_ui=True)
        try:
            report_pdf.write_live_report(
                path,
                written=written,
                host=os.environ.get("COMPUTERNAME", "unknown"),
                interface=interface or "default",
                packets=int(stats.get("packets", 0)),
                flows=int(stats.get("flows", 0)),
                attacks=int(stats.get("attacks", 0)),
                normal=int(stats.get("normal", 0)),
                saved=int(live_capture.live_total(LIVE_DB)),
                blocked=list(self._blocked),
                rows=rows,
            )
        except Exception as exc:
            messagebox.showerror("Report failed", f"Cannot write the PDF:\n{exc}")
            return
        self._report_dir = str(path.parent)
        try:
            os.startfile(str(path))
        except Exception:
            pass
        messagebox.showinfo("Report saved", f"PDF saved to:\n{path}")
        self.live_note.config(text=f"PDF saved · {path.name}")

    # ---------- keyboard controls ----------
    def _bind_keys(self) -> None:
        for i, key in enumerate(("overview", "alerts", "incidents", "predict", "live"), 1):
            self.bind_all(f"<Control-Key-{i}>", lambda _e, k=key: self._show_tab(k))
        self.bind_all("<F1>", lambda _e: self._show_shortcuts())
        self.bind_all("<F5>", lambda _e: self._refresh_current())
        self.bind_all("<Control-o>", lambda _e: self._key_predict())
        self.bind_all("<Control-s>", lambda _e: self._key_report())
        self.bind_all("<Control-l>", lambda _e: self._key_toggle_live())
        self.bind_all("<Alt-Left>", lambda _e: self._alerts_page(-1))
        self.bind_all("<Alt-Right>", lambda _e: self._alerts_page(1))
        self.live_tree.bind("<Key-t>", lambda _e: self._live_trace())
        self.live_tree.bind("<Key-b>", lambda _e: self._live_block())
        self.live_tree.bind("<Key-u>", lambda _e: self._live_unblock())

    def _key_predict(self) -> None:
        self._show_tab("predict")
        self.run_predict()

    def _key_report(self) -> None:
        if self.current != "live":
            self._show_tab("live")
        self._live_report()

    def _key_toggle_live(self) -> None:
        if self.current != "live":
            self._show_tab("live")
        self.toggle_live()

    def _alerts_page(self, step: int) -> None:
        if self.current != "alerts":
            return
        self.load_alerts(getattr(self, "page", 1) + step)

    def _refresh_current(self) -> None:
        key = self.current
        if key == "overview":
            self.load_overview()
        elif key == "alerts":
            self._fill_filter_options()
            self.load_alerts(getattr(self, "page", 1))
        elif key == "incidents":
            self.load_incidents()
        elif key == "predict":
            path = self._predict_path
            if path and Path(path).exists():
                self._score_predict(path)
            else:
                self.run_predict()
        elif key == "live":
            self._refresh_live_help()
            self._refresh_blocked(refresh_ui=False)
            self._live_signature = None
            self.load_live()

    def _show_shortcuts(self) -> None:
        win = tk.Toplevel(self)
        win.title("Keyboard shortcuts")
        win.configure(bg=BG)
        win.resizable(False, False)
        win.transient(self)
        win.geometry(f"+{self.winfo_rootx() + 140}+{self.winfo_rooty() + 90}")
        head = tk.Frame(win, bg=TOPBAR)
        head.pack(fill="x")
        tk.Label(head, text="KEYBOARD SHORTCUTS", bg=TOPBAR, fg=INK,
                 font=(self.head_family, 13, "bold"), padx=18, pady=13).pack(side="left")
        body = tk.Frame(win, bg=PANEL, highlightthickness=1, highlightbackground=BORDER)
        body.pack(fill="both", expand=True)
        shortcuts = [
            ("F1", "Show this list"),
            ("F5", "Refresh the current tab"),
            ("Ctrl+1 ... Ctrl+5", "Overview, Alerts, Incidents, Predict, Live capture"),
            ("Ctrl+O", "Choose a CSV and predict"),
            ("Ctrl+S", "Save the live report as a PDF"),
            ("Ctrl+L", "Start or stop live capture"),
            ("Alt+Left / Alt+Right", "Previous / next page in Alerts"),
            ("Up / Down", "Move through rows in the focused table"),
            ("T", "Trace program for the selected live flow"),
            ("B", "Block the selected live flow address"),
            ("U", "Unblock the selected live flow address"),
        ]
        for key, text in shortcuts:
            row = tk.Frame(body, bg=PANEL)
            row.pack(fill="x", padx=16, pady=4)
            tk.Label(row, text=key, bg=PANEL_HEAD, fg=ACCENT, width=20,
                     font=(self.mono_family, 9, "bold"), padx=8, pady=4,
                     anchor="w").pack(side="left")
            tk.Label(row, text=text, bg=PANEL, fg=FG, font=("Segoe UI", 10),
                     anchor="w").pack(side="left", padx=(10, 0))
        foot = tk.Frame(body, bg=PANEL)
        foot.pack(fill="x", padx=16, pady=(12, 14))
        ttk.Button(foot, text="Close  (Esc)", style="Accent.TButton",
                   command=win.destroy).pack(side="right")
        win.bind("<Escape>", lambda _e: win.destroy())
        win.focus_force()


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
