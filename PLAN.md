# Project plan

## Phase 1 — Dataset inspection & leak-free preprocessing (`src/preprocess.py`)
- Inspect NSL-KDD, UNSW-NB15, and CIC-IDS2017.
- Build a leak-free preprocessing pipeline (fit on train only).
- Save processed splits to `data/processed/`.

## Phase 2 — Baseline classifier & evaluation metrics (`src/train.py`, `src/evaluate.py`)
- Train baseline classifiers.
- Report precision, recall, F1-score, false positive rate, and confusion matrix.

## Phase 3 — Anomaly + multi-class comparison & artifact saving (`models/`)
- Add Isolation Forest and autoencoder anomaly detection.
- Compare multi-class results.
- Save models to `models/`.

## Phase 4 — Real-time/batch inference & alert interface (`src/infer.py`)
- Batch inference on new records.
- Alert output with severity.
