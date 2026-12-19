"""IDS Console desktop window (pywebview).

Starts the local dashboard server on a free port on 127.0.0.1 only, then
opens a native window with pywebview (Edge WebView2 on Windows). No browser,
no address bar, no URL to type.

Closing the window stops live capture, if it runs, and stops the server.

Run from source:  .venv\\Scripts\\python.exe web_dashboard\\desktop.py
Self test:        .venv\\Scripts\\python.exe web_dashboard\\desktop.py --selftest
"""

from __future__ import annotations

import csv
import io
import json
import sys
import threading
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
for _path in (str(HERE), str(PROJECT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import server  # noqa: E402

APP_TITLE = "AI Intrusion Detection System"
WINDOW_WIDTH = 1440
WINDOW_HEIGHT = 900
MIN_SIZE = (1024, 640)


def say(text: str) -> None:
    """Print when a stdout exists (source run, or a console that allows it)."""
    stream = sys.stdout
    if stream is None:
        return
    try:
        print(text, flush=True)
    except Exception:
        pass


def _attach_console() -> None:
    """Let --selftest print OK from a windowed exe started in a console."""
    if sys.stdout is not None:
        return
    try:
        import ctypes

        if ctypes.windll.kernel32.AttachConsole(-1):
            sys.stdout = open("CONOUT$", "w", encoding="utf-8", buffering=1)
            sys.stderr = open("CONOUT$", "w", encoding="utf-8", buffering=1)
    except Exception:
        pass


def _error_box(title: str, text: str) -> None:
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(0, text, title, 0x10)
    except Exception:
        pass


def start_server() -> tuple[server.Server, threading.Thread, int]:
    """Start the HTTP server on a free port the OS picks, on 127.0.0.1."""
    srv = server.make_server(0)
    srv.daemon_threads = True
    port = int(srv.server_address[1])
    thread = threading.Thread(
        target=srv.serve_forever,
        kwargs={"poll_interval": 0.2},
        name="ids-http",
        daemon=True,
    )
    thread.start()
    return srv, thread, port


def stop_server(srv: server.Server, thread: threading.Thread) -> None:
    """Stop live capture, stop the server and wait for its thread."""
    server.stop_capture()
    try:
        srv.shutdown()
    except Exception:
        pass
    try:
        srv.server_close()
    except Exception:
        pass
    thread.join(timeout=5.0)


def _request(url: str, payload: dict | None = None, timeout: float = 60.0) -> tuple[int, bytes]:
    if payload is None:
        req = urllib.request.Request(url, method="GET")
    else:
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
    with urllib.request.urlopen(req, timeout=timeout) as res:
        return res.status, res.read()


def _sample_csv() -> str:
    """One valid NSL-KDD row for the Predict self test."""
    import live_capture

    features = list(live_capture.FEATURES)
    row = {name: "0" for name in features}
    row.update({"protocol_type": "tcp", "service": "http", "flag": "SF"})
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(features)
    writer.writerow([row[name] for name in features])
    return buf.getvalue()


def selftest() -> int:
    """Start the server, check the static page and the five screens, exit."""
    srv = None
    thread = None
    try:
        srv, thread, port = start_server()
        base = f"http://127.0.0.1:{port}"
        checks: list[tuple[str, int, bytes | dict | None]] = []

        status, body = _request(base + "/")
        if status != 200 or b"screen-overview" not in body or b"screen-predict" not in body:
            raise RuntimeError("The dashboard page did not load.")
        checks.append(("page", status, None))

        screens = [
            ("overview", "/api/overview", None),
            ("alerts", "/api/alerts?page=1", None),
            ("live", "/api/live/status", None),
            ("incidents", "/api/incidents?page=1", None),
            ("predict", "/api/predict", {"csv": _sample_csv()}),
        ]
        overview = None
        for name, path, payload in screens:
            status, raw = _request(base + path, payload)
            data = json.loads(raw.decode("utf-8"))
            if status != 200 or not isinstance(data, dict) or "error" in data:
                raise RuntimeError(f"{name} API failed with status {status}: {raw[:200]!r}")
            if name == "incidents" and data.get("total") != 200:
                raise RuntimeError(f"incidents total is {data.get('total')}, expected 200.")
            if name == "predict" and not data.get("ok"):
                raise RuntimeError("Predict API returned ok = false.")
            if name == "overview":
                overview = data.get("kpis") or {}
            checks.append((name, status, None))

        kpis = overview or {}
        if kpis.get("alerts") != 8111 or kpis.get("malware") != 50 or kpis.get("incidents") != 200:
            raise RuntimeError(
                f"Overview numbers changed: alerts={kpis.get('alerts')}, "
                f"malware={kpis.get('malware')}, incidents={kpis.get('incidents')}."
            )
        say(
            "OK - server, page and five screen APIs returned 200 "
            f"(alerts {kpis.get('alerts')}, malware {kpis.get('malware')}, "
            f"incidents {kpis.get('incidents')})."
        )
        return 0
    except Exception as exc:
        say(f"SELFTEST FAILED: {exc}")
        return 1
    finally:
        if srv is not None and thread is not None:
            stop_server(srv, thread)


def run_app() -> int:
    """Open the native window. Close stops capture and the server."""
    srv = None
    thread = None
    try:
        import webview

        srv, thread, port = start_server()
        url = f"http://127.0.0.1:{port}/"
        window = webview.create_window(
            APP_TITLE,
            url,
            width=WINDOW_WIDTH,
            height=WINDOW_HEIGHT,
            min_size=MIN_SIZE,
            background_color="#090f1a",
        )
        webview.start()
        del window
        return 0
    except Exception as exc:
        _error_box(APP_TITLE, f"The app could not start.\n\n{exc}")
        return 1
    finally:
        if srv is not None and thread is not None:
            stop_server(srv, thread)


def main() -> int:
    if "--selftest" in sys.argv:
        _attach_console()
        return selftest()
    return run_app()


if __name__ == "__main__":
    raise SystemExit(main())
