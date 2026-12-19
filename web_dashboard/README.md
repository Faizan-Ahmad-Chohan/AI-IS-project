# IDS web dashboard

A dark SOC front end for the same IDS engine as the Tkinter desktop app
(`desktop_app.py`). It reads the same saved data and uses the same models.
The Tkinter app is not changed and stays as a backup.

## Desktop app (IDSConsole.exe)

`IDSConsole.exe` is a native Windows window. It needs no browser and no URL.
`desktop.py` starts the dashboard server on a free local port on `127.0.0.1`
only, then opens a window titled "AI Intrusion Detection System" (about
1440x900) with pywebview and the Edge WebView2 runtime. Closing the window
stops live capture, if it runs, and stops the server.

- Start: double-click `IDSConsole.exe`.
- Self test: `IDSConsole.exe --selftest` starts the server, checks the page
  and the five screen APIs, prints `OK` and exits with code 0.
- Live Capture needs administrator rights: right-click `IDSConsole.exe` and
  choose **Run as administrator**.
- Bundled read-only files (static files, `output/alerts.db`,
  `output/ids_binary.joblib`) come from the exe bundle. Writable data
  (`output/live_alerts.db`) stays in `output/` next to the exe.
- The Tkinter `IDSApp.exe` is not changed.

Run the desktop window from source:

```
.venv\Scripts\python.exe web_dashboard\desktop.py
```

Self test from source:

```
.venv\Scripts\python.exe web_dashboard\desktop.py --selftest
```

The window needs the pywebview package in `.venv`:

```
.venv\Scripts\python.exe -m pip install pywebview
```

Rebuild `IDSConsole.exe` after a code change (run from the project folder):

```
.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean --onefile --windowed --name IDSConsole --paths . --paths src --add-data "output/alerts.db;output" --add-data "output/ids_binary.joblib;output" --add-data "web_dashboard/static;web_dashboard/static" --collect-all scapy --collect-all webview --collect-all pythonnet --collect-all clr_loader --collect-submodules sklearn --collect-data sklearn --hidden-import pandas --hidden-import joblib --hidden-import scipy --hidden-import bottle --hidden-import proxy_tools --hidden-import _cffi_backend --hidden-import infer --hidden-import live_capture web_dashboard/desktop.py
```

The build writes `dist\IDSConsole.exe` (copy it next to `IDSApp.exe`).

## Run

From the project folder:

```
.venv\Scripts\python.exe web_dashboard\server.py
```

Then open <http://127.0.0.1:8765> in a browser. The server prints the URL
when it starts. Press Ctrl+C to stop it. The server listens on
`127.0.0.1:8765` only.

## Screens

- **Overview**: totals, alerts over time, severity, kill-chain stages and
  the latest alerts. Same numbers as the Tkinter Overview tab.
- **Alerts**: the saved alert log from `output/alerts.db`. Filter by
  severity, attack type and text. Server-side filter and pages of 100 rows.
- **Live Capture**: start and stop a live capture on one network card.
  Shows counters (packets, flows, normal, suspicious, attacks, suppressed)
  and the live flow stream. Uses the same engine as the Tkinter Live tab:
  a flow with score 0.70 or more is an attack and is saved; a score from
  0.50 to 0.70 stays in the stream as suspicious and is not saved.
  Identical attacks inside one minute are counted as suppressed.
- **Incidents**: the 200 correlated incidents from `output/alerts.db`,
  with P(malware) and Risk. Server-side pages of 50 rows and a detail panel.
- **Predict**: upload a CSV with the 41 NSL-KDD feature columns. The rows
  are scored in memory with `output/ids_binary.joblib` through
  `src/infer.py`.   Limit: 2 MB and 1,000 rows. The upload is not saved.
  Missing columns are listed by name and block scoring. Extra columns
  (for example `label` or `difficulty`) are ignored and listed.

## Files and data safety

- Backend: `server.py`. Python standard library only (`http.server` and
  `sqlite3`). No extra installs.
- Front end: `static/index.html`, `static/styles.css`, `static/app.js`.
  Plain HTML, CSS and JavaScript with no CDN or external fonts, so it
  works offline.
- `output/alerts.db` is opened in read-only mode and never changes.
- Live capture writes only to `output/live_alerts.db`, the same file the
  Tkinter app writes.
- Predict runs in memory and writes no files.

## Live Capture needs Scapy, Npcap and administrator rights

The live engine needs the Scapy package, the Npcap driver for Windows
(<https://npcap.com>, tick "Install Npcap in WinPcap API-compatible Mode"),
and administrator rights. Windows blocks packet capture for normal users.

If Scapy or Npcap is missing, or the server has no administrator rights,
the Live Capture screen shows the exact message and command.

To run the server as administrator for Live Capture:

1. Right-click Command Prompt and choose **Run as administrator**.
2. Run:

```
cd /d D:\ids_project
.venv\Scripts\python.exe web_dashboard\server.py
```

Overview, Alerts, Incidents and Predict do not need administrator rights.
