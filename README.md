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
- Live packet capture on a real network.

## Data
- Raw data lives in `data/raw/` (NSL-KDD, UNSW-NB15, CIC-IDS2017). Do not modify it.
- Processed splits are written to `data/processed/` by `src/preprocess.py`.

## How to run (local Jupyter)
1. Use the project venv: `.venv` (Python 3.14).
2. Install deps if missing:
   `pip install pandas numpy scikit-learn matplotlib seaborn joblib jupyter imbalanced-learn`
3. Preprocess (optional, creates `data/processed/`):
   `python src/preprocess.py`
4. Open the notebook:
   `jupyter notebook notebooks/ids_lab.ipynb`
5. Run all cells top to bottom. Outputs go to `output/`.

## How to run (Google Colab)
1. Upload `notebooks/ids_lab.ipynb` to Colab.
2. Upload the raw data folder `data/raw/nsl_kdd/` (or mount Google Drive with the project).
3. Install deps in a cell:
   `!pip install pandas numpy scikit-learn matplotlib seaborn joblib imbalanced-learn`
4. Set the working directory to the project root so `data/raw/...` resolves.
5. Run all cells. If paths differ, edit the `os.chdir` block in the first cell.

## Quick checks
- Leak checks only: `python src/preprocess.py --check`
- Full preprocess: `python src/preprocess.py`

## Desktop app (Windows .exe)
`IDSApp.exe` is a native window. It needs no browser and no server.
It reads `output/alerts.db` (read-only) and scores new CSVs with `output/ids_binary.joblib`.

- Start: double-click `IDSApp.exe` (or the **IDS App** shortcut on the Desktop).
- Tabs: Overview, Alerts, Incidents, Predict.
- The database and the model are packed inside the exe. It also uses the
  `output/` folder next to the exe when that folder exists.

Rebuild the exe after a code change:

```
.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean --onefile --windowed ^
  --name IDSApp --add-data "output/alerts.db;output" ^
  --add-data "output/ids_binary.joblib;output" desktop_app.py
```

Run the app from source: `.venv\Scripts\python.exe desktop_app.py`
