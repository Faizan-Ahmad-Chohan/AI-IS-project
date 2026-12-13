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

## CSV samples for the Predict tab
- The Predict tab needs a CSV with a header line of the 41 NSL-KDD feature names. The raw `KDDTest+.txt` and `KDDTrain+.txt` have no header, so the tab rejects them.
- `src/make_csv_samples.py` writes `data/samples/KDDTest_mixed_20.csv` (10 normal + 10 attack), `KDDTest_200.csv`, and `KDDTrain_200.csv`. It reads `data/raw/` only; raw files are not changed.
- `src/infer.py` scores a CSV offline with the same binary model. Checked: 20 rows scored, 6 called attack.
- `data/` is git-ignored, so the sample CSV files stay on the laptop. Run the script again to rebuild them.
- Button text fix: the accent buttons (Start capture, Apply, Choose CSV) had dark text on a dark background. The text color is now light.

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
