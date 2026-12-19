# Progress

## Status
- Data downloaded to `data/raw/` (NSL-KDD, UNSW-NB15, CIC-IDS2017, TUANDROMD).
- Notebook `notebooks/ids_lab.ipynb` written and executed (Part A + Part B).
- Notebook `notebooks/part_c.ipynb` written and executed (Part C).
- Artifacts saved in `output/`.

## Commands run
- Downloaded NSL-KDD, UNSW-NB15, CIC-IDS2017 via curl.
- Created venv in `ids_lab/.venv` (on C drive) with pandas, numpy, scikit-learn, matplotlib, seaborn, joblib, jupyter, imbalanced-learn.
- Enabled Windows long paths via registry.
- Executed notebook via nbconvert.

## Part C results
- Kill-chain stages mapped for all NSL-KDD attack labels (Reconnaissance, Delivery, Initial Access, Privilege Escalation).
- Malware classifier (TUANDROMD, RF): accuracy 0.9925, precision 0.9972, recall 0.9935, F1 0.9953, FPR 0.0111.
- SQLite alerts DB: 8111 IDS alerts, 50 malware samples, 200 correlated incidents.
- Trend charts saved to `output/figures/c4_*.png`.

## Desktop app + live capture
- `desktop_app.py` and `IDSApp.exe` (Tkinter, PyInstaller onefile): tabs Overview, Alerts, Incidents, Predict, Live Capture.
- The four saved-data tabs read `output/alerts.db` read-only. They do not change.
- `live_capture.py`: reads packets from one network card, groups them into flows, builds the 41 NSL-KDD features, scores each flow with `output/ids_binary.joblib`, and writes attack flows to `output/live_alerts.db`.
- Needs Scapy (`pip install scapy`), the Npcap driver, and administrator rights.
- Checked: `--selftest` exit 0 for the source and for the exe; offline flow test (fake packets -> flow -> features -> score -> DB) wrote 10 attack rows for a simulated port scan and called a normal HTTPS flow normal.
- Npcap 1.90 installed on the demo laptop (driver `npcap` running, `wpcap.dll` and `Packet.dll` in System32).
- Checked on the real card: 12 s capture around 3 web requests gave 149 packets, 33 flows, 32 flow called normal, 1 flow called attack (http, flag S0, score 0.59, severity medium).

## Live Capture actions
- Select a row in the live table to act on it.
- Trace program: runs `netstat -ano`, finds the PID of the open connection to the target, then `tasklist` names the program. Checked on a real connection: it named `svchost.exe (PID 4456)`.
- Block address: adds two Windows Firewall rules (in and out) named `IDS block <ip> (in|out)`. Needs administrator rights. It asks first, and Unblock address removes both rules.
- Save report: writes `output/reports/live_report_<time>.md` with the counters, every flow in the window, the attack list and the blocked addresses, then opens it.
- Recent live rows now carry sport, dport and protocol so the actions know the target port.
- The exe failed to score ("No module named 'sklearn'") because the model libraries were imported late and PyInstaller left them out. `live_capture.py` now imports joblib, pandas and sklearn at the top, and the build adds `--collect-submodules sklearn --collect-data sklearn --hidden-import pandas --hidden-import joblib --hidden-import scipy`. Checked in the exe: 4,233 packets, 27 flows scored, 3 attack flows.
- The window size now comes from the screen so the action bar stays above the taskbar.
- Redesigned `desktop_app.py` into a dark SOC interface: header status pills, icon sidebar, colored KPI icon cards, `Alerts over time` area chart, `Severity distribution` donut chart, `Kill-chain stages` bar chart, zebra-striped tables, and right-side detail inspectors across Alerts, Incidents, Predict, and Live Capture (with Trace/Block/Unblock/Save report inside the inspector). Added IP validation before Windows Firewall commands.

- Layout fix: the right-hand inspector packed its action bar after the field list, so on a 1366x768 screen the buttons (Trace program, Block address, Unblock, Save report) were cut off. The action bar now packs to the bottom first, so it always shows.
- The window now opens at the top of the screen (`+x+8`) and is at most `screen height - 104` tall, so the bottom of the window stays above the Windows taskbar.
- Checked: `--selftest` exit 0 for `desktop_app.py` and for the rebuilt `IDSApp.exe` (107.0 MB). Tab screenshots saved in `output/screenshots/tab_*.png`.

## CSV samples for the Predict tab
- The Predict tab needs a CSV with a header line of the 41 NSL-KDD feature names. The raw `KDDTest+.txt` and `KDDTrain+.txt` have no header, so the tab rejects them.
- `src/make_csv_samples.py` writes `data/samples/KDDTest_mixed_20.csv` (10 normal + 10 attack), `KDDTest_200.csv`, and `KDDTrain_200.csv`. It reads `data/raw/` only; raw files are not changed.
- `src/infer.py` scores a CSV offline with the same binary model. Checked: 20 rows scored, 6 called attack.
- `data/` is git-ignored, so the sample CSV files stay on the laptop. Run the script again to rebuild them.
- Button text fix: the accent buttons (Start capture, Apply, Choose CSV) had dark text on a dark background. The text color is now light.

## Live Capture: full classification per flow
- `live_capture.py` now scores each live flow with three models: `output/ids_binary.joblib` (attack/normal + score), `output/ids_multi_tuned.joblib` (DoS, Probe, R2L, U2R or normal + confidence), and `output/malware_clf.joblib` (malware or goodware hint + probability).
- The malware model expects 241 Android app markers (TUANDROMD permissions and API calls). A live flow has no app record, so each marker is set to 1 only when its name is found in the visible payload bytes (first 8,192 bytes of the flow). Encrypted traffic shows no markers and stays at the model's low base chance (0.0419). This is a hint, not a proof.
- `output/live_alerts.db` gained four columns: `attack_type`, `type_conf`, `malware`, `malware_prob`. `open_live_db` adds them to an older table with `ALTER TABLE`. The saved-data tabs still read `output/alerts.db` read-only and do not change.
- Live tab: new `Class` and `Malware` table columns. The flow inspector shows `Attack class` and `Malware hint` on one line per field, so the action bar stays visible. The report includes both columns and explains them.
- Checked offline: a flow with markers in its payload got class DoS (0.54) and goodware (0.245); an empty-payload flow got goodware (0.0419); a saved row read back all four columns; an old-schema DB was migrated. `py_compile` OK, `--selftest` exit 0 for the source.

## Live capture fixes, PDF report and keyboard controls
- Live tab stat cards no longer show "—". When no capture runs, the cards show 0 for the session counters and the saved attack count from `output/live_alerts.db` (`Packets 0`, `Flows 0`, `Attack flows 166`, `Normal flows 0` on the demo DB). While capture runs they show the session counters again.
- `output/live_alerts.db` is migrated when the Live tab opens (`live_capture.ensure_live_db`), so old tables gain `attack_type`, `type_conf`, `malware` and `malware_prob`. Old rows keep empty values and show `—`.
- New module `report_pdf.py`: builds an A4 landscape PDF with ReportLab. It has a dark header bar, five summary cards (packets, flows, attacks, normal, saved attacks), a meta strip, class and severity summaries, the flow table, the attack table, notes and page numbers. `Save PDF report` (or Ctrl+S) writes `output/reports/live_report_<time>.pdf` and opens it.
- ReportLab is added to the build (`IDSApp.spec` collects `reportlab`) and to the venv.
- Keyboard controls: Ctrl+1 to Ctrl+5 switch tabs, F1 opens the shortcut list, F5 refreshes the current tab, Ctrl+O picks a CSV on Predict, Ctrl+S saves the live PDF report, Ctrl+L starts or stops capture, Alt+Left/Right pages through Alerts, Up/Down moves in the focused table, and T/B/U trace, block or unblock the selected live flow. The sidebar footer has an `F1 Keyboard shortcuts` label.
- Checked: `py_compile` OK, `desktop_app.py --selftest` exit 0, idle cards show `0 0 166 0`, a PDF of 166 saved rows was written through the app path.

## Save PDF report: user picks the name and folder
- `Save PDF report` and Ctrl+S now open a Save As dialog. The user types the file name and picks the folder. The default name is `live_report_<time>.pdf` in `output/reports/`.
- The app remembers the last folder chosen for the next report. Cancel writes no file. A name without `.pdf` gets the `.pdf` ending added.
- Source checked with a test that faked the Save As dialog: file written at the chosen path, cancel wrote nothing.
- Checked in the built `IDSApp.exe` (Dec 19 14:47 build): Live tab -> Save PDF report opened the Save As window with the default name `live_report_<time>.pdf` in `output/reports`. A custom name in a custom folder (`soc_scan_dec19.pdf` in `Documents\IDS Custom Reports`) saved a 15-page PDF, the app showed the `Report saved` box with the full path, and the PDF opened in Edge. Ctrl+S was not tried in the exe.

## Fix: dst_host_srv_diff_host_rate in live_capture.py
- Before, `dst_host_srv_diff_host_rate` was always 0. The count asked for flows with a different destination host, but the list already held only flows to the current destination host.
- The feature is the share of flows to the same destination host and service that come from a different source host. The flow history now keeps the source IP, and the count uses `h["src"] != flow.src`.
- Checked in the source: 4 flows to the same host and service from 2 source hosts gave rates `0.0, 0.5, 0.3333, 0.5`, and one source host gave `0.0`. `py_compile` OK, `desktop_app.py --selftest` exit 0.
- Rebuilt `IDSApp.exe` (Dec 19 14:47, 110,866,964 bytes). `--selftest` exit 0. Read back the bundled `live_capture` code from the exe: it now uses `h['src'] != flow.src`.

## Code review fixes (desktop_app.py, live_capture.py)
- `desktop_app.py`: Predict tab now shows an error if the model has no `"attack"` class. Before, a missing class silently used the last column of the score list.
- `desktop_app.py`: CSV scoring now runs in a background thread and the table fills in on the UI thread. A second score run drops the result of the first one, so a big CSV no longer freezes the window.
- `live_capture.py`: `stop()` now waits for the reaper thread to score the open flows before it returns, so the table reload after Stop shows every flow. Each capture session has its own stop event and the sniffer drops packets that arrive after stop.
- SQLite connections in `live_capture.py` and the read-only `alerts.db` connection in `desktop_app.py` now set `busy_timeout = 5000` (5 s), so a read and a write rarely fail with "database is locked".
- Checked in the source: `py_compile` OK, `desktop_app.py --selftest` exit 0. A test showed the stop waited 0.2 s for the reaper and left 0 flows, a model without `"attack"` returned the guard error, a 20-row CSV was scored in the background and filled 20 table rows.
- Rebuilt `IDSApp.exe` (Dec 19 15:14, 110,865,623 bytes). `--selftest` exit 0. Read back the bundled `desktop_app` and `live_capture` code from the exe: they hold the guard, the background scoring and the `busy_timeout` lines.

## Evaluation metrics (NSL-KDD test set)
Binary detection:

| Model | Accuracy | Detection rate | False alarm rate |
|---|---|---|---|
| Logistic Regression | 0.7541 | 0.6240 | 0.0740 |
| Decision Tree | 0.7857 | 0.6471 | 0.0312 |
| Random Forest | 0.7669 | 0.6113 | 0.0274 |

AI experiments (macro F1):

| Run | Macro F1 |
|---|---|
| RF binary (base) | 0.7658 |
| RF binary (balanced) | 0.7782 |
| RF multi (base) | 0.4843 |
| RF multi (tuned) | 0.4906 |
| RF multi (top 20) | 0.4758 |
| Isolation Forest | 0.8385 |

## Live capture false positives: marginal scores no longer saved as attacks
- Field case: a program retrying HTTPS to one Cloudflare address produced 199 saved "DoS, medium" live alerts, all flag S0 with scores 0.51-0.64. Live mode saved every flow over the model's built-in 0.50 cut.
- `live_capture.py`: live alerts now need score >= 0.70 (`LIVE_ALERT_THRESHOLD`, also where severity becomes high). Flows scoring 0.50-0.70 are labelled `suspicious`: visible in the stream, counted separately, not saved to `live_alerts.db`.
- A marginal flow still escalates to `attack` when the pattern is hostile: >= 10 distinct destination ports on one host, or >= 10 distinct sources hitting one host/port, inside 10 s. A retrying program hits one port on one host, so it stays suspicious; a port scan still alerts.
- Identical alert flows (same source, destination, port, service, flag) inside 60 s collapse to one saved alert; repeats count as `suppressed`.
- Checked with the real binary model on simulated flows: normal HTTPS x5 -> 5 normal; S0 HTTPS retries x20 (scores ~0.59) -> 0 attacks, 20 suspicious; port scan x40 -> 31 attacks, 9 suspicious. `tests/test_live_capture.py`: 8 passed. `py_compile` OK for `live_capture.py` and `desktop_app.py`.
