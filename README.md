# Intrusion Detection System (IDS) Project

## Scope

In scope:
- NSL-KDD intrusion detection: binary (normal vs attack) and multi-class (normal, DoS, Probe, R2L, U2R).
- Leak-free preprocessing fit on the training set only.
- Baseline models: Logistic Regression, Decision Tree, Random Forest.
- AI experiments: class imbalance handling, hyperparameter tuning, top-20 feature selection, Isolation Forest anomaly detection, robustness to noise, explainability notes.
- Metrics: precision, recall, F1-score, false positive rate, confusion matrix (never accuracy alone).
- Artifacts: trained models, figures, CSV results, processed splits.
- Part C: kill-chain mapping of NSL-KDD attacks, malware classifier on public data (TUANDROMD), SQLite alert correlation layer, trend charts.

Out of scope (not yet built):
- Security report and AI report (6-10 pages each).
- Live capture of a whole network or a router. The Live Capture tab sees only this laptop.

## Data
- Raw data lives in `data/raw/` (NSL-KDD, UNSW-NB15, CIC-IDS2017). Do not modify it.
- Processed splits are written to `data/processed/` by `src/preprocess.py`.

## How to run (local Jupyter)
1. Use the project venv: `.venv` (Python 3.14).
2. Install deps if missing:
   `pip install pandas numpy scikit-learn matplotlib seaborn joblib jupyter imbalanced-learn scapy`
3. Preprocess (optional, creates `data/processed/`):
   `python src/preprocess.py`
4. Open the notebook:
   `jupyter notebook notebooks/ids_lab.ipynb`
5. Run all cells top to bottom. Outputs go to `output/`.

## How to run (Google Colab)
1. Upload `notebooks/ids_lab.ipynb` to Colab.
2. Upload the raw data folder `data/raw/nsl_kdd/` (or mount Google Drive with the project).
3. Install deps in a cell:
   `!pip install pandas numpy scikit-learn matplotlib seaborn joblib imbalanced-learn scapy`
4. Set the working directory to the project root so `data/raw/...` resolves.
5. Run all cells. If paths differ, edit the `os.chdir` block in the first cell.

## Quick checks
- Leak checks only: `python src/preprocess.py --check`
- Full preprocess: `python src/preprocess.py`

## Desktop app (Windows .exe)
`IDSApp.exe` is a native window. It needs no browser and no server.
It reads `output/alerts.db` (read-only) and scores new CSVs with `output/ids_binary.joblib`.

- Start: double-click `IDSApp.exe` (or the **IDS App** shortcut on the Desktop).
- Tabs: Overview, Alerts, Incidents, Predict, Live Capture.
- The database and the model are packed inside the exe. It also uses the
  `output/` folder next to the exe when that folder exists.

### Live Capture tab
This tab watches the network card of this laptop and scores each connection
(flow) as it happens. Attack flows are saved in `output/live_alerts.db`. The
other four tabs still read `output/alerts.db` and never change.

Install these two things first:

1. Scapy: `.venv\Scripts\python.exe -m pip install scapy`
2. Npcap, the free Windows packet driver: <https://npcap.com/#download>
   Tick "Install Npcap in WinPcap API-compatible Mode" during setup.

Then right-click `IDSApp.exe` and choose **Run as administrator**, because
Windows blocks packet capture for normal users. Pick the network card, press
**Start capture**, and use the laptop normally.

The flow features are an approximation of NSL-KDD. Fields that live inside the
packet payload (`logged_in`, `hot`, `num_failed_logins`) stay at 0, because an
encrypted or ordinary laptop view cannot see them.

Rebuild the exe after a code change:

```
.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean --onefile --windowed ^
  --name IDSApp --add-data "output/alerts.db;output" ^
  --add-data "output/ids_binary.joblib;output" ^
  --collect-all scapy desktop_app.py
```

Run the app from source: `.venv\Scripts\python.exe desktop_app.py`

## Web dashboard (new dark SOC front end)
`web_dashboard/` is a second front end for the same engine. The Tkinter app
stays as a backup. The backend uses only the Python standard library
(`http.server` and `sqlite3`). The front end is plain HTML, CSS and JavaScript
with no CDN, so it works offline. It reads `output/alerts.db` in read-only
mode and `output/live_alerts.db` for live alerts.

Run it from the project folder:

```
.venv\Scripts\python.exe web_dashboard\server.py
```

Then open <http://127.0.0.1:8765> in a browser. The server prints the URL when
it starts. Press Ctrl+C to stop it.

Screens: Overview, Alerts, Live Capture, Incidents, Predict. See
`web_dashboard/README.md` for details, including the administrator and
Npcap note for Live Capture.

Desktop window: `IDSConsole.exe` (built from `web_dashboard/desktop.py`)
opens the same dashboard in a native window with no browser. The Tkinter
`IDSApp.exe` is not changed and stays as a backup. Run `IDSConsole.exe` as
administrator for Live Capture. The build command is in
`web_dashboard/README.md`.
