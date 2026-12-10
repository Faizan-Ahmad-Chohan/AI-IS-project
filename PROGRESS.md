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
