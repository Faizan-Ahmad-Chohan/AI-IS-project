"""Local web dashboard for the IDS project.

A new front end for the same engine. It uses the Python standard library
only (http.server + sqlite3) and reads the saved data in output/alerts.db
in read-only mode. The Tkinter app (desktop_app.py) is not changed.

Run:  .venv\\Scripts\\python.exe web_dashboard\\server.py
URL:  http://127.0.0.1:8765
"""

from __future__ import annotations

import ctypes
import json
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

FROZEN = getattr(sys, "frozen", False)
# Same scheme as desktop_app.py: read-only files come from next to the exe
# first, then from the PyInstaller bundle. Writable files stay next to the exe.
BASE = Path(sys.executable).resolve().parent if FROZEN else Path(__file__).resolve().parent.parent
BUNDLE = Path(getattr(sys, "_MEIPASS", BASE))
ROOT = BASE


def resource(*parts: str) -> Path:
    """Find a file next to the exe/script first, then inside the bundle."""
    for root in (BASE, BUNDLE):
        candidate = root.joinpath(*parts)
        if candidate.exists():
            return candidate
    return BASE.joinpath(*parts)


STATIC = resource("web_dashboard", "static")
ALERTS_DB = resource("output", "alerts.db")
LIVE_DB = BASE / "output" / "live_alerts.db"
MODEL_PATH = resource("output", "ids_binary.joblib")
HOST = "127.0.0.1"
PORT = 8765
PER_PAGE = 100  # same page size as the Tkinter Alerts tab

# Same live-capture engine as desktop_app.py. live_capture.py is not changed.
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import live_capture  # noqa: E402

# Same CSV scoring code as the Predict tab (src/infer.py is not changed).
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
import infer  # noqa: E402


# ---------- saved-data database (read-only) ----------
def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{ALERTS_DB}?mode=ro", uri=True, timeout=5.0)
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.row_factory = sqlite3.Row
    return conn


def query(sql: str, args: tuple = ()) -> list[sqlite3.Row]:
    with connect() as conn:
        return conn.execute(sql, args).fetchall()


def one(sql: str, args: tuple = ()):
    rows = query(sql, args)
    return rows[0][0] if rows else 0


class ApiError(Exception):
    """A request error with a clear message for the browser."""

    def __init__(self, message: str, status: int = 400,
                 payload: dict | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.payload = payload or {}


# ---------- API handlers ----------
def api_overview(_params: dict) -> dict:
    """Same numbers and queries as desktop_app.load_overview."""
    if not ALERTS_DB.exists():
        raise FileNotFoundError("output/alerts.db was not found.")
    alerts = one("SELECT COUNT(*) FROM ids_alerts")
    attacks = one("SELECT COUNT(*) FROM ids_alerts WHERE prediction = 'attack'")
    malware = one("SELECT COUNT(*) FROM malware_samples")
    incidents = one("SELECT COUNT(*) FROM correlated_incidents")
    window = query("SELECT MIN(ts) AS a, MAX(ts) AS b FROM ids_alerts")[0]

    # Same hourly bucket logic as the Tkinter Overview.
    raw_hours = query(
        "SELECT substr(ts, 1, 13) AS hr, COUNT(*) AS c "
        "FROM ids_alerts GROUP BY hr ORDER BY hr"
    )
    timeline: list[dict] = []
    if len(raw_hours) > 64:
        step = max(len(raw_hours) // 48, 1)
        for i in range(0, len(raw_hours), step):
            chunk = raw_hours[i:i + step]
            timeline.append({
                "hr": str(chunk[0]["hr"]),
                "count": sum(r["c"] for r in chunk) // len(chunk),
            })
    else:
        timeline = [{"hr": str(r["hr"]), "count": r["c"]} for r in raw_hours]

    severity = [
        {"label": str(r["label"]), "count": r["count"]}
        for r in query(
            "SELECT severity AS label, COUNT(*) AS count FROM ids_alerts "
            "GROUP BY severity ORDER BY count DESC"
        )
    ]
    stages = [
        {"label": str(r["label"]), "count": r["count"]}
        for r in query(
            "SELECT stage AS label, COUNT(*) AS count FROM ids_alerts "
            "GROUP BY stage ORDER BY count DESC"
        )
    ]
    latest = [dict(r) for r in query(
        "SELECT * FROM ids_alerts ORDER BY id DESC LIMIT 8"
    )]
    return {
        "kpis": {
            "alerts": alerts,
            "attacks": attacks,
            "attack_pct": round((100 * attacks / alerts), 1) if alerts else 0.0,
            "malware": malware,
            "incidents": incidents,
            "window": {"a": str(window["a"]) if window["a"] else "",
                       "b": str(window["b"]) if window["b"] else ""},
        },
        "timeline": timeline,
        "severity": severity,
        "stages": stages,
        "latest": latest,
    }


def _text_param(params: dict, name: str) -> str:
    value = (params.get(name) or [""])[0]
    return value.strip()


def api_alerts(params: dict) -> dict:
    """Server-side filter and page of ids_alerts (same filters as Tkinter)."""
    if not ALERTS_DB.exists():
        raise FileNotFoundError("output/alerts.db was not found.")

    severity = _text_param(params, "severity")
    stage = _text_param(params, "stage")
    text = _text_param(params, "q")
    try:
        page = int(_text_param(params, "page") or "1")
    except ValueError:
        page = 1

    where: list[str] = []
    args: list = []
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
    rows = [dict(r) for r in query(
        f"SELECT * FROM ids_alerts{clause} ORDER BY id DESC LIMIT ? OFFSET ?",
        tuple(args) + (PER_PAGE, (page - 1) * PER_PAGE),
    )]
    severities = ["Any"] + [str(r[0]) for r in query(
        "SELECT DISTINCT severity FROM ids_alerts ORDER BY 1"
    )]
    stages = ["Any"] + [str(r[0]) for r in query(
        "SELECT DISTINCT stage FROM ids_alerts ORDER BY 1"
    )]
    return {
        "page": page,
        "pages": pages,
        "per_page": PER_PAGE,
        "total": total,
        "rows": rows,
        "filter_options": {"severity": severities, "stage": stages},
        "filters": {"severity": severity or "Any", "stage": stage or "Any", "q": text},
    }


# ---------- Live capture (same engine as desktop_app.py) ----------
_LIVE_LOCK = threading.Lock()
_CAPTURER = None
_IFACES: list[dict] | None = None

if FROZEN:
    ADMIN_HELP = (
        "Live capture needs administrator rights. Close this app, then "
        "right-click IDSConsole.exe and choose Run as administrator."
    )
else:
    ADMIN_HELP = (
        "Live capture needs administrator rights. Open Command Prompt as "
        "administrator (right-click Command Prompt, then Run as administrator), "
        "then run:\n\n"
        f"cd /d {ROOT}\n"
        ".venv\\Scripts\\python.exe web_dashboard\\server.py"
    )


def severity_for(score: float) -> str:
    """Same severity bands as desktop_app.severity_for."""
    if score >= 0.90:
        return "critical"
    if score >= 0.70:
        return "high"
    if score >= 0.40:
        return "medium"
    return "low"


def is_admin() -> bool:
    """True when the server has administrator rights (Windows)."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return True


def interfaces() -> list[dict]:
    """(label, name) pairs from live_capture.list_interfaces(), cached."""
    global _IFACES
    if _IFACES is None:
        _IFACES = [
            {"label": label, "name": name}
            for label, name in live_capture.list_interfaces()
        ]
    return _IFACES


def _live_rows(capturer) -> tuple[list[dict], str]:
    """Newest flows first: live session rows, or saved rows from live_alerts.db."""
    if capturer is not None and capturer.stats["flows"]:
        rows = []
        for item in capturer.recent_flows():
            row = dict(item)
            row["label"] = str(row.get("prediction") or "normal")
            rows.append(row)
        return rows, "live"
    rows = []
    for item in live_capture.live_alerts(LIVE_DB, limit=300):
        row = dict(item)
        score = float(row.get("score") or 0.0)
        # Old saved rows can hold marginal scores. Show the live label.
        row["label"] = live_capture.classify_live(
            str(row.get("prediction") or ""), score
        )
        rows.append(row)
    return rows, "saved"


def live_payload() -> dict:
    ready, ready_message = live_capture.capture_ready()
    admin = is_admin()
    with _LIVE_LOCK:
        capturer = _CAPTURER
        stats = dict(capturer.stats) if capturer is not None else {
            "packets": 0, "flows": 0, "attacks": 0, "normal": 0,
            "suspicious": 0, "suppressed": 0, "started": None,
            "error": "", "running": False,
        }
        rows, mode = _live_rows(capturer)
    notice = ""
    help_text = ""
    if not ready:
        notice = ready_message
        help_text = live_capture.INSTALL_HELP
    elif not admin:
        notice = (
            "The server is not running as administrator. Windows blocks "
            "packet capture for normal users."
        )
        help_text = ADMIN_HELP
    return {
        "ready": ready,
        "ready_message": ready_message,
        "admin": admin,
        "notice": notice,
        "help": help_text,
        "interfaces": interfaces(),
        "running": bool(stats.get("running")),
        "stats": stats,
        "mode": mode,
        "saved_total": live_capture.live_total(LIVE_DB),
        "flows": rows,
    }


def api_live_status(_params: dict) -> dict:
    return live_payload()


def api_live_start(data: dict) -> dict:
    """Start capture on one interface from live_capture.list_interfaces().

    Only the interface name is read from the request. A BPF filter, a file
    path or a command from the browser is never used.
    """
    global _CAPTURER
    if not MODEL_PATH.exists():
        return {"ok": False, "message": "output/ids_binary.joblib was not found."}
    ready, message = live_capture.capture_ready()
    if not ready:
        return {"ok": False, "message": message}
    if not is_admin():
        return {
            "ok": False,
            "message": "The server is not running as administrator. " + ADMIN_HELP,
        }
    wanted = data.get("iface")
    wanted = wanted if isinstance(wanted, str) else ""
    allowed = [item["name"] for item in interfaces()]
    if wanted not in allowed:
        return {"ok": False, "message": "Unknown network interface."}
    with _LIVE_LOCK:
        if _CAPTURER is None:
            _CAPTURER = live_capture.LiveCapturer(LIVE_DB, MODEL_PATH, severity_for)
        started, message = _CAPTURER.start(wanted)
    return {"ok": started, "message": message, "status": live_payload()}


def stop_capture() -> None:
    """Stop a running live capture, if any. Used on app close."""
    with _LIVE_LOCK:
        capturer = _CAPTURER
    if capturer is not None:
        try:
            capturer.stop()
        except Exception:
            pass


def api_live_stop(_data: dict) -> dict:
    stop_capture()
    return {"ok": True, "message": "Capture stopped.", "status": live_payload()}


# ---------- Incidents (saved data, read-only) ----------
INCIDENTS_PER_PAGE = 50


def api_incidents(params: dict) -> dict:
    """Server-side page of correlated_incidents (same join as Tkinter)."""
    if not ALERTS_DB.exists():
        raise FileNotFoundError("output/alerts.db was not found.")
    try:
        page = int(_text_param(params, "page") or "1")
    except ValueError:
        page = 1
    total = one("SELECT COUNT(*) FROM correlated_incidents")
    pages = max((total + INCIDENTS_PER_PAGE - 1) // INCIDENTS_PER_PAGE, 1)
    page = min(max(page, 1), pages)
    rows = [dict(r) for r in query(
        "SELECT c.id, c.alert_id, c.malware_id, c.risk_score, c.note, "
        "a.ts, a.src, a.dst, a.stage, a.severity, "
        "m.sample_id, m.probability "
        "FROM correlated_incidents c "
        "LEFT JOIN ids_alerts a ON a.id = c.alert_id "
        "LEFT JOIN malware_samples m ON m.id = c.malware_id "
        "ORDER BY c.risk_score DESC, c.id LIMIT ? OFFSET ?",
        (INCIDENTS_PER_PAGE, (page - 1) * INCIDENTS_PER_PAGE),
    )]
    return {
        "page": page,
        "pages": pages,
        "per_page": INCIDENTS_PER_PAGE,
        "total": total,
        "rows": rows,
    }


# ---------- Predict (CSV scored in memory with output/ids_binary.joblib) ----------
PREDICT_MAX_BYTES = 2 * 1024 * 1024
PREDICT_MAX_ROWS = 1000

_PREDICT_LOCK = threading.Lock()
_PREDICT_MODEL = None


def _predict_model():
    global _PREDICT_MODEL
    with _PREDICT_LOCK:
        if _PREDICT_MODEL is None:
            if not MODEL_PATH.exists():
                raise ApiError("output/ids_binary.joblib was not found.", 404)
            import joblib

            _PREDICT_MODEL = joblib.load(MODEL_PATH)
        return _PREDICT_MODEL


def api_predict(data: dict) -> dict:
    """Score CSV text in memory. Nothing is written to disk."""
    import io

    import pandas as pd

    text = data.get("csv")
    if not isinstance(text, str) or not text.strip():
        raise ApiError("No CSV text was sent. Choose a CSV file first.", 400)
    if len(text.encode("utf-8")) > PREDICT_MAX_BYTES:
        raise ApiError("The CSV file is too large. The limit is 2 MB.", 413)
    try:
        df = pd.read_csv(io.StringIO(text))
    except Exception as exc:
        raise ApiError(f"Cannot read the CSV: {exc}", 400)

    features = list(infer.FEATURES)
    df.columns = [str(c) for c in df.columns]
    columns = list(df.columns)
    missing = [c for c in features if c not in columns]
    extra = [c for c in columns if c not in features]
    if missing:
        msg = "Missing columns: " + ", ".join(missing)
        if extra:
            msg += ". Extra columns: " + ", ".join(extra)
        raise ApiError(msg + ".", 400, {"missing": missing, "extra": extra})
    if df.empty:
        raise ApiError("The CSV has no data rows.", 400)
    if len(df) > PREDICT_MAX_ROWS:
        raise ApiError(
            f"The CSV has {len(df):,} rows. The limit is {PREDICT_MAX_ROWS:,} rows.",
            400,
        )

    model = _predict_model()
    classes = list(getattr(model, "classes_", []))
    if "attack" not in classes:
        raise ApiError("The model has no 'attack' class.", 500)
    try:
        scored = infer.score(df, model)
    except Exception as exc:
        raise ApiError(f"Scoring failed: {exc}", 400)

    def cell(value) -> str:
        try:
            if pd.isna(value):
                return ""
        except Exception:
            pass
        return str(value)

    scores = [float(s) for s in scored["score"]]
    rows = []
    for idx, (_, row) in enumerate(scored.iterrows(), start=1):
        rows.append({
            "row": idx,
            "prediction": str(row["prediction"]),
            "score": round(float(row["score"]), 6),
            "severity": str(row["severity"]),
            "protocol_type": cell(row.get("protocol_type")),
            "service": cell(row.get("service")),
            "flag": cell(row.get("flag")),
        })
    attacks = sum(1 for r in rows if r["prediction"] == "attack")
    return {
        "ok": True,
        "rows_scored": len(rows),
        "attacks": attacks,
        "normal": len(rows) - attacks,
        "high": sum(1 for s in scores if s >= 0.70),
        "mean_score": round(sum(scores) / len(scores), 4) if scores else 0.0,
        "extra_columns": extra,
        "rows": rows,
    }


API_ROUTES = {
    "/api/overview": api_overview,
    "/api/alerts": api_alerts,
    "/api/live/status": api_live_status,
    "/api/incidents": api_incidents,
}

POST_ROUTES = {
    "/api/live/start": (api_live_start, 4096, "Request body is too large."),
    "/api/live/stop": (api_live_stop, 4096, "Request body is too large."),
    "/api/predict": (
        api_predict,
        PREDICT_MAX_BYTES + 65536,
        "The CSV file is too large. The limit is 2 MB.",
    ),
}


# ---------- HTTP server ----------
class Handler(BaseHTTPRequestHandler):
    server_version = "IDSWebDashboard/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        sys.stderr.write("[web] %s\n" % (format % args))

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, rel: str) -> None:
        path = (STATIC / rel).resolve()
        if STATIC.resolve() not in path.parents and path != STATIC.resolve():
            self.send_error(403)
            return
        if not path.is_file():
            self.send_error(404)
            return
        types = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".svg": "image/svg+xml",
            ".png": "image/png",
            ".ico": "image/x-icon",
        }
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", types.get(path.suffix.lower(), "application/octet-stream"))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        if path.startswith("/api/"):
            handler = API_ROUTES.get(path)
            if handler is None:
                self._send_json(404, {"error": "Unknown API route."})
                return
            try:
                params = parse_qs(parsed.query, keep_blank_values=True)
                self._send_json(200, handler(params))
            except FileNotFoundError as exc:
                self._send_json(404, {"error": str(exc)})
            except Exception as exc:
                self._send_json(500, {"error": f"{exc.__class__.__name__}: {exc}"})
            return
        if path == "/":
            path = "/index.html"
        self._send_file(path.lstrip("/"))

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        route = POST_ROUTES.get(parsed.path)
        if route is None:
            self._send_json(404, {"error": "Unknown API route."})
            return
        handler, limit, too_large = route
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0:
            self._send_json(400, {"error": "Bad Content-Length."})
            return
        if length > limit:
            self._send_json(413, {"error": too_large})
            return
        raw = self.rfile.read(length) if length else b""
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            data = {}
        if not isinstance(data, dict):
            data = {}
        try:
            self._send_json(200, handler(data))
        except ApiError as exc:
            self._send_json(exc.status, {"error": str(exc), **exc.payload})
        except Exception as exc:
            self._send_json(500, {"error": f"{exc.__class__.__name__}: {exc}"})


class Server(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def make_server(port: int = PORT) -> Server:
    return Server((HOST, port), Handler)


def main() -> int:
    try:
        server = make_server(PORT)
    except OSError as exc:
        print(
            f"Cannot listen on {HOST}:{PORT} ({exc}). "
            "Close the other dashboard or free the port, then try again.",
            file=sys.stderr,
            flush=True,
        )
        return 1
    url = f"http://{HOST}:{PORT}"
    print(f"IDS web dashboard: {url}", flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
