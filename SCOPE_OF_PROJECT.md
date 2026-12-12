# Scope of the Project

## AI-Based Intrusion Detection System with Kill-Chain Mapping and a Windows Desktop Alert App

**Project type:** Academic project (Parts A, B and C + desktop tool)
**Deliverable:** Python and scikit-learn models, a SQLite alert database, and a native Windows application (`IDSApp.exe`)
**Date:** 12 December 2026

---

## 1. Background

A network intrusion detection system (IDS) reads records of network traffic and
decides if each record is normal traffic or an attack. Classic IDS tools use
hand-written rules. A rule-based tool only catches attacks that somebody already
wrote a rule for. A machine learning (ML) model learns the pattern from data, so
it can also catch attacks it has not seen by name.

Two problems make this hard in practice:

1. **Attack traffic is rare.** Most traffic is normal. A model that says
   "normal" every time looks correct in most rows, but it catches nothing. So a
   single number such as accuracy hides failure.
2. **Attack types are uneven.** Some attack families have thousands of rows and
   some have a few dozen. A model can ignore a rare family and still score well.

This project builds a full IDS chain around these two problems: clean data,
train models, measure them honestly, map each attack to a stage of the attack,
store the results, and show them to a user in a real Windows app.

---

## 2. Problem statement

Given a labelled record of one network connection (41 fields such as byte
counts, error rates and connection counts), the system must decide:

1. **Is this record normal or an attack?** (binary detection)
2. **If it is an attack, which family is it?** (DoS, Probe, R2L or U2R)
3. **Where in the cyber kill chain does this attack sit?** (Reconnaissance,
   Delivery, Initial Access, Privilege Escalation)
4. **How serious is it?** (a severity label and a risk score, stored in a database)
5. **Can the same model score live traffic from this laptop?** (a desktop tab
   that reads real packets)

The results must be reported with **precision, recall, F1-score, false positive
rate (FPR) and a confusion matrix**. Accuracy is never reported alone.

---

## 3. Aim

Build an end-to-end, leak-free intrusion detection pipeline that classifies
network records, explains the result as an attack stage and severity, stores the
alerts in a database, and presents them in a native Windows desktop application
that can also score live traffic from the local machine.

---

## 4. Objectives

| # | Objective | How it is met |
|---|---|---|
| O1 | Clean the data without leakage | `src/preprocess.py`: scaler and encoder fit on the training rows only, then applied to test rows |
| O2 | Train reference models | Logistic Regression, Decision Tree, Random Forest |
| O3 | Test the effect of class imbalance | Random Forest with `class_weight='balanced'` |
| O4 | Test tuning and feature reduction | Hyperparameter search, top-20 feature model |
| O5 | Test an unsupervised option | Isolation Forest (no labels needed) |
| O6 | Test robustness | Repeat the test with 5%, 10% and 20% input noise |
| O7 | Explain the model | Feature importance ranking |
| O8 | Add attack context | Map each attack name to a kill-chain stage and a severity |
| O9 | Correlate two signals | Pair an IDS alert with a malware verdict to form one incident |
| O10 | Deliver a usable tool | Tkinter desktop app packaged as `IDSApp.exe`, five tabs |
| O11 | Score real traffic | Live Capture tab: packets -> flows -> 41 features -> score -> database |

---

## 5. Scope: what this project covers

### 5.1 Data preparation
- Load the NSL-KDD train and test files with the correct 41 column names.
- Group the 22 attack names into 4 families (DoS, Probe, R2L, U2R) and into a
  binary label (normal / attack).
- Build a scikit-learn pipeline: standard scaling for the numeric fields and
  one-hot encoding for `protocol_type`, `service` and `flag`.
- **Fit every preprocessing step on the training split only.** The test split is
  only transformed, never fitted.
- Save a leak check that fails if any label column reaches the feature matrix.
- Write the processed arrays to `data/processed/`.

### 5.2 Model training and comparison
- Binary detection (normal vs attack) with Logistic Regression, Decision Tree
  and Random Forest.
- Five-class detection (normal, DoS, Probe, R2L, U2R) with Random Forest.
- Imbalance handling, tuning, top-20 feature selection, Isolation Forest.
- Noise robustness at 5%, 10% and 20%.
- Every trained model, every figure and every result table is saved to `output/`.

### 5.3 Evaluation
- Precision, recall, F1, FPR and the full confusion matrix for each model.
- Per-class precision, recall and F1 for the multi-class models.
- Macro F1 for comparison between runs, because the classes are unbalanced.
- A written reading of each number: what it means and what it hides.

### 5.4 Attack context and storage
- Kill-chain mapping for every NSL-KDD attack name.
- Severity for each alert (critical, high, medium, low).
- A SQLite database (`output/alerts.db`) with three tables: alerts, malware
  samples, incidents.
- Correlation rule: one attack alert plus one malware sample raise one incident
  with a risk score.

### 5.5 Malware classifier (second signal)
- A Random Forest classifier on the TUANDROMD Android malware dataset, used to
  feed the correlation step with a malware verdict and a confidence score.

### 5.6 Desktop application
- A native Windows window (Tkinter, packaged with PyInstaller as one `.exe`).
  It needs no browser and no web server.
- Five tabs: **Overview, Alerts, Incidents, Predict, Live Capture**.
- The four saved-data tabs read `output/alerts.db` read-only: filters by
  severity and stage, a searchable alert table, an incident table with risk
  scores, and a CSV scoring form.
- A Desktop shortcut starts the app.
- Project documentation: `README.md`, `PROJECT_GUIDE.md`, `PROGRESS.md`,
  `PLAN.md`, `AGENTS.md`.

### 5.7 Live capture (laptop traffic)
- Read packets from one chosen network card with Scapy.
- Group packets into flows; both directions of a connection count as one flow,
  so the counters look like one NSL-KDD record.
- Build the 41 NSL-KDD features per flow with a 2-second time window and the
  last 100 connections to the same host.
- Score each finished flow with the saved binary model.
- Write attack flows to a **separate** database `output/live_alerts.db`, so the
  saved demo tabs never change.
- Show counters and a newest-first table that refreshes once per second.
- If Scapy or the Npcap driver is missing, show the install steps in the tab
  instead of a hidden error.

### 5.8 Verification done
- Leak checks and `--selftest` runs pass (exit code 0) for the source and for
  the packaged exe.
- An offline flow test with fake packets turned 16 packets into 13 flows, and a
  simulated port scan produced 10 attack rows.
- A real capture on this laptop (Npcap 1.90 installed) saw 149 packets and 33
  flows in about 12 seconds around three web page loads: 32 flows were called
  normal, 1 flow was called attack (service `http`, flag `S0`, score 0.59,
  severity medium).

---

## 6. Out of scope

These items are outside the project boundary. They are named so the boundary is
clear.

| Not included | Reason |
|---|---|
| Protection or blocking (firewall, IPS mode) | The system detects and reports only; it does not stop traffic |
| Monitoring a whole network, a switch or a router | Live Capture sees one laptop only; no port mirroring or span port |
| Reading encrypted payloads | Most traffic is TLS; only packet headers and sizes are used |
| A production server, cloud deployment or multi-user service | The deliverable is a local single-user Windows app |
| Login, user accounts, role control | The app is a local demo tool |
| Deep learning models (LSTM, CNN) and a sequence model over many flows | Not required by the objectives; named as future work |
| Retraining on live traffic, online learning | The live tab uses the frozen saved model |
| Real malware analysis or sandboxing | Malware labels come from a public static-feature dataset |
| The written AI report and security report (6-10 pages each) | Separate documents, not built here |
| `src/infer.py` batch scoring module | The app scores CSV files directly; a separate module is not written |
| Dataset update or regeneration | `data/raw/` is read-only by project rule |

---

## 7. Data used

| Dataset | Content | Role in this project | Change allowed |
|---|---|---|---|
| NSL-KDD (`KDDTrain+`, `KDDTest+`) | 41 features per connection, 22 attack names | Train and test the IDS models | No, read-only |
| TUANDROMD | Android app features, malware or benign | Train the malware classifier | No, read-only |
| UNSW-NB15 | Another network dataset | Downloaded and inspected only | No, read-only |
| CIC-IDS2017 | Another network dataset | Downloaded and inspected only | No, read-only |

Split sizes for the reported test: 22,544 rows (12,833 attack, 9,711 normal;
DoS 7,460, Probe 2,421, R2L 2,885, U2R 67).

---

## 8. Method and architecture

```
data/raw (read-only)
      |
      v
src/preprocess.py       clean, encode, scale  (fit on train only)
      |
      v
models: LogReg, Decision Tree, Random Forest, Isolation Forest
      |
      +--> predictions --> killchain.py --> severity
      |                                        |
      |                                        v
      |                             output/alerts.db (SQLite)
      |                                        ^
      +--> correlate.py <-- malware_clf.joblib  |
                                               |
                              desktop_app.py (Tkinter, IDSApp.exe)
                                               ^
                              live_capture.py (Scapy) --> output/live_alerts.db
```

Design rules kept through the project:

- **No leakage:** preprocessing is fit on the training rows only.
- **No hidden numbers:** every model is reported with precision, recall, F1, FPR
  and the confusion matrix.
- **No data damage:** nothing in `data/raw/` is edited.
- **Separate stores:** demo data (`alerts.db`) and live data
  (`live_alerts.db`) never mix.

---

## 9. Results

All numbers below come from the NSL-KDD test split (`KDDTest+`, 22,544 rows).
The saved binary model was scored again for this document, so the counts are
reproducible.

### 9.1 Binary detection (normal vs attack)

| Model | Precision (attack) | Recall (attack) | F1 (attack) | FPR | Macro F1 |
|---|---|---|---|---|---|
| Logistic Regression | 0.918 | 0.624 | 0.743 | 0.074 | - |
| Decision Tree | 0.965 | 0.647 | 0.775 | 0.031 | - |
| **Random Forest (saved model)** | **0.967** | **0.611** | **0.749** | **0.027** | **0.766** |

Confusion matrix, Random Forest, saved model (`ids_binary.joblib`):

|  | Predicted attack | Predicted normal |
|---|---|---|
| **True attack** (12,833) | 7,845 (TP) | 4,988 (FN) |
| **True normal** (9,711) | 266 (FP) | 9,445 (TN) |

Reading:

- Precision 0.967: when the model says "attack", it is right about 97 times in 100.
- Recall 0.611: it finds about 61% of real attacks, so it misses about 39%.
- FPR 0.027: about 3 normal connections in 100 raise a false alarm.
- Accuracy is 0.7669, but it is only a context number. A model that always says
  "normal" would score 0.431 here and catch nothing.

### 9.2 Five-class detection (Random Forest)

Tuned model (`ids_multi_tuned.joblib`), macro F1 = 0.4906:

| Class | Precision | Recall | F1 | Rows |
|---|---|---|---|---|
| DoS | 0.963 | 0.814 | 0.882 | 7,460 |
| Probe | 0.821 | 0.595 | 0.690 | 2,421 |
| R2L | 0.937 | 0.021 | 0.040 | 2,885 |
| U2R | 0.667 | 0.030 | 0.057 | 67 |
| normal | 0.656 | 0.974 | 0.784 | 9,711 |

Confusion matrix, tuned model (rows = true, columns = predicted):

| True \ Predicted | DoS | Probe | R2L | U2R | normal |
|---|---|---|---|---|---|
| DoS | 6,070 | 125 | 0 | 0 | 1,265 |
| Probe | 164 | 1,441 | 0 | 0 | 816 |
| R2L | 0 | 2 | 59 | 1 | 2,823 |
| U2R | 0 | 0 | 4 | 2 | 61 |
| normal | 67 | 188 | 0 | 0 | 9,456 |

Reading: DoS and Probe are detected well. R2L and U2R are almost always missed,
because they have few rows and look like normal traffic in these 41 features.
The base model (`ids_multi.joblib`, macro F1 0.4843) shows the same pattern.

### 9.3 AI experiments (macro F1)

| Run | Macro F1 | Meaning |
|---|---|---|
| RF binary (base) | 0.7658 | starting point |
| RF binary (balanced) | 0.7782 | class weights gave a small gain |
| RF multi (base) | 0.4843 | 5-class problem is much harder |
| RF multi (tuned) | 0.4906 | tuning gave a small gain |
| RF multi (top 20 features) | 0.4758 | 20 features are nearly as good as 41 |
| Isolation Forest | 0.8385 | finds attacks without labels, but raises more false alarms |

### 9.4 Noise robustness (binary Random Forest)

| Noise level | Recall (detection rate) | FPR |
|---|---|---|
| 0.00 | 0.611 | 0.027 |
| 0.05 | 0.558 | 0.038 |
| 0.10 | 0.546 | 0.039 |
| 0.20 | 0.525 | 0.042 |

Detection falls and false alarms rise as the input gets noisy, but the model does
not collapse.

### 9.5 Malware classifier (TUANDROMD)

| Precision | Recall | F1 | FPR | Accuracy (context only) |
|---|---|---|---|---|
| 0.9972 | 0.9935 | 0.9953 | 0.0111 | 0.9925 |

### 9.6 Stored data

| Item | Count |
|---|---|
| Alerts in `output/alerts.db` | 8,111 |
| Malware samples | 50 |
| Correlated incidents | 200 |

The alerts are demo rows built from NSL-KDD test rows. Only the Live Capture tab
uses real traffic.

---

## 10. Limits and threats to validity

1. **Recall is the weak point.** About 39% of attacks are missed. Precision is
   high because the model is cautious.
2. **Rare classes fail.** R2L and U2R recall is below 0.05. Few training rows and
   strong overlap with normal traffic explain this.
3. **Feature approximation in live mode.** Payload fields (`logged_in`, `hot`,
   `num_failed_logins`) stay at 0 in a live flow. Time-window counts are
   approximated. Live scores are close to test scores, not equal to them.
4. **One laptop only.** Live Capture sees traffic on this machine. It cannot see
   other devices on the network.
5. **Encrypted traffic.** Only packet headers and sizes are visible.
6. **Driver and rights.** Live capture needs the Npcap driver and administrator
   rights. Windows blocks packet capture for normal users.
7. **Dataset age.** NSL-KDD is a research dataset from older traffic. Modern
   traffic patterns differ.
8. **Demo alerts.** The 8,111 saved alerts are not from a live network; they are
   scored test rows.

---

## 11. Tools and environment

| Item | Value |
|---|---|
| Language | Python 3.14 |
| Main libraries | pandas, numpy, scikit-learn 1.9.1, matplotlib, seaborn, joblib, imbalanced-learn, scapy 2.8.0 |
| Packaging | PyInstaller, one-file windowed build, about 90 MB |
| User interface | Tkinter (standard library) |
| Database | SQLite (`output/alerts.db`, `output/live_alerts.db`) |
| Driver for live capture | Npcap 1.90, WinPcap API-compatible mode |
| Platform | Windows 10/11 |
| Version control | Git, GitHub (<https://github.com/Faizan-Ahmad-Chohan/AI-IS-project>) |

---

## 12. Mapping to the project plan

| Phase | Plan item | Status |
|---|---|---|
| 1 | Dataset inspection and leak-free preprocessing | Done |
| 2 | Baseline classifiers and full metrics | Done |
| 3 | Anomaly models, multi-class comparison, saved artifacts | Done |
| 4 | Batch inference and alert interface | Done through the desktop app (Predict tab); a separate `src/infer.py` is not written |
| Part C | Kill chain, malware classifier, SQLite correlation, trend charts | Done |
| Extra | Native Windows desktop app with five tabs | Done |
| Extra | Live Capture of local traffic | Done, verified on one laptop |

---

## 13. How the scope is used

- **In class:** open `IDSApp.exe` from the Desktop shortcut, show the Overview
  cards, the filters on 8,000+ alerts, the incidents, the Predict tab, and the
  Live Capture tab while browsing the web.
- **To reproduce results:** run `src/preprocess.py`, then
  `src/run_partb.py` and `src/run_partb2.py`, or open the two notebooks.
- **To read the code:** start with `README.md`, then `PROJECT_GUIDE.md`, then
  `desktop_app.py` and `live_capture.py`.

---

## 14. Possible future work (outside the current scope)

1. Improve recall: cost-sensitive learning, better sampling, a sequence model
   that sees several connections together.
2. Add more R2L and U2R data.
3. Wire the five-class model and the malware model into the live tab.
4. Capture at a router or switch port to cover the whole network.
5. Add automatic response, such as a temporary IP block.
6. Write `src/infer.py` for scheduled batch scoring.

---

## 15. Summary

The project covers the full path from raw public data to a working Windows tool.
It uses leak-free preprocessing, three reference models plus four AI experiments,
an honest metric set with confusion matrices, a kill-chain and severity layer, a
SQLite alert store with correlation, a native five-tab desktop app, and a live
capture tab that scores this laptop's own traffic. Known weak points (recall about
0.61, R2L and U2R near zero) are reported and explained, not hidden.
