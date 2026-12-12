# Project Guide — Intrusion Detection System (IDS)

This file explains the project in plain words: what it does, how each part works,
what the numbers mean, and how to show it in class.

---

## 1. What this project is

It is an **intrusion detection system**. It looks at network traffic records and
decides: is this normal traffic, or is it an attack?

It also answers two follow-up questions:

1. **What kind of attack is it?** (DoS, Probe, R2L, U2R)
2. **Where is the attack in the cyber kill chain?** (Reconnaissance, Delivery, …)

It then stores the alerts in a database, links each attack alert with a malware
verdict, and shows everything in a Windows desktop app.

The data comes from **NSL-KDD**, a public network traffic dataset that is used
for intrusion detection research. The malware test uses **TUANDROMD**, a public
Android malware dataset.

---

## 2. The test data

| Dataset | What it is | How this project uses it |
|---|---|---|
| NSL-KDD | Network connections, 41 features, each row has a label | Train and test the detector |
| TUANDROMD | Android apps, each marked malware or benign | Train the malware classifier |
| UNSW-NB15 | Another network dataset | Downloaded, used for inspection |
| CIC-IDS2017 | Another network dataset | Downloaded, used for inspection |

Each NSL-KDD row is one network connection. It has numbers such as how many bytes
were sent, how many connections went to the same host, and how many login
failures happened. It also has three text fields: `protocol_type`, `service`
and `flag`.

The label tells the truth: `normal`, or one of 22 attack names
(`neptune`, `satan`, `guess_passwd`, `rootkit`, …). These 22 names are grouped
into 4 families:

| Family | Meaning | Example attacks |
|---|---|---|
| DoS | The service is flooded and stops working | neptune, smurf, pod |
| Probe | The attacker scans and probes the network | nmap, portsweep, satan |
| R2L | Remote to local: the attacker gets in from outside | guess_passwd, ftp_write |
| U2R | User to root: a normal user becomes admin | buffer_overflow, rootkit |

---

## 3. The pipeline, step by step

```
raw data  ->  clean and scale  ->  train model  ->  predictions
                                                      |
                                     kill-chain stage + severity
                                                      |
                                        SQLite alert database
                                                      |
                            web dashboard (alerts, incidents, predict)
```

**Step 1 — Clean the data (`src/preprocess.py`).**
Text fields are turned into numbers. Numbers are scaled to a small range.
One important rule: the cleaning is **fit on the training data only**, then
applied to the test data. If you fit on all data, the model secretly sees the
test answers. That is called **leakage**, and it makes results look better than
they are. This project avoids it.

**Step 2 — Train the models.**
Three simple models are trained first: Logistic Regression, Decision Tree and
Random Forest. Then a set of AI experiments:

| Experiment | Question it answers |
|---|---|
| B1 Class imbalance | NUKE attacks are rare. Does `class_weight='balanced'` help? |
| B2 Hyperparameter tuning | Do better settings make the forest stronger? |
| B3 Top-20 features | Can 20 features replace 41 with little loss? |
| B4 Isolation Forest | Can it find attacks without any labels? |
| B5 Noise test | Does the model still work when the numbers are noisy? |
| B6 Explainability | Which features matter most? |

**Step 3 — Kill chain (`src/killchain.py`).**
Every attack name is mapped to a Cyber Kill Chain stage. Example: `nmap` is
Reconnaissance, `neptune` is Delivery, `guess_passwd` is Initial Access,
`rootkit` is Privilege Escalation.

**Step 4 — Alerts and correlation (`src/correlate.py`).**
Attack predictions become **alerts** in a SQLite database
(`output/alerts.db`). Each alert gets a stage and a severity. The malware
classifier scores the Android samples. Then the two are paired: an attack alert
plus a malware sample becomes one **incident** with a risk score.

**Step 5 — Desktop app (`desktop_app.py`, `IDSApp.exe`).**
A Windows window shows the alerts, the incidents and the charts. It can also
score a new CSV file with the trained model.

---

## 4. The numbers, and what they mean

These come from the NSL-KDD test set.

| Model | Precision | Recall (detection rate) | F1 | False alarm rate |
|---|---|---|---|---|
| Logistic Regression | 0.918 | 0.624 | 0.743 | 0.074 |
| Decision Tree | 0.965 | 0.647 | 0.775 | 0.031 |
| Random Forest | 0.967 | 0.611 | 0.749 | 0.027 |

Read it like this:

- **Precision** = when the model says "attack", how often it is right. 0.967 is high.
- **Recall** = of all real attacks, how many the model finds. 0.611 means it
  misses about 39% of attacks. This is the weak point.
- **False alarm rate** = of all normal traffic, how much is wrongly called an attack.
  0.027 means about 3 in 100 normal connections raise a false alarm.
- **F1** mixes precision and recall into one number.

Never report accuracy alone. The data is unbalanced, so a model that always says
"normal" can look good on accuracy and still catch nothing.

AI experiments (macro F1):

| Run | Macro F1 | Meaning |
|---|---|---|
| RF binary (base) | 0.766 | starting point |
| RF binary (balanced) | 0.778 | class weights gave a small gain |
| RF multi (base) | 0.484 | 5-class problem is much harder |
| RF multi (tuned) | 0.491 | tuning gave a small gain |
| RF multi (top 20) | 0.476 | 20 features are almost as good as 41 |
| Isolation Forest | 0.839 | finds attacks without labels, but makes more false alarms |

Noise test (binary Random Forest):

| Noise level | Detection rate | False alarm rate |
|---|---|---|
| 0.00 | 0.611 | 0.027 |
| 0.05 | 0.558 | 0.038 |
| 0.10 | 0.546 | 0.039 |
| 0.20 | 0.525 | 0.042 |

So when the input gets noisy, detection falls and false alarms rise. The model
is fairly stable, but not strong.

Malware classifier (TUANDROMD): accuracy 0.9925, precision 0.9972,
recall 0.9935, F1 0.9953, false alarm rate 0.0111.

---

## 5. What each file does

| Path | What it is |
|---|---|
| `README.md` | Short scope and run steps |
| `PLAN.md` | The 4 project phases |
| `AGENTS.md` | Working rules (no data changes, no leakage, full metrics) |
| `PROGRESS.md` | Current status and all results |
| `PROJECT_GUIDE.md` | This file |
| `src/preprocess.py` | Clean the data, save processed splits, leak check |
| `src/build_notebook.py` | Builds the Part A + B notebook |
| `src/run_partb.py` | Trains all Part B experiments, saves the tuned model |
| `src/run_partb2.py` | Re-runs the later Part B experiments and writes the comparison CSV |
| `src/killchain.py` | Attack name to kill-chain stage map |
| `src/correlate.py` | SQLite alert and incident layer |
| `src/build_partc.py` | Builds the Part C notebook |
| `src/infer.py` | *(not written yet)* batch scoring and alert severity |
| `notebooks/ids_lab.ipynb` | Part A + Part B notebook, already run |
| `notebooks/part_c.ipynb` | Part C notebook, already run |
| `desktop_app.py` | The desktop app source (Tkinter window) |
| `IDSApp.exe` | The desktop app. Double-click to start it. |
| `data/raw/` | Original datasets. **Never change these.** |
| `data/processed/` | Cleaned arrays and the fitted preprocessor |
| `output/ids_binary.joblib` | Trained binary model (normal vs attack) |
| `output/ids_multi.joblib` | Trained multi-class model (5 classes) |
| `output/ids_multi_tuned.joblib` | Tuned multi-class model |
| `output/malware_clf.joblib` | Trained malware classifier |
| `output/alerts.db` | SQLite database: alerts, malware samples, incidents |
| `output/live_alerts.db` | Attack connections found by the Live Capture tab |
| `live_capture.py` | Live packet capture for the Live Capture tab |
| `output/figures/` | All charts |
| `output/model_comparison.csv` | The macro F1 table |

---

## 6. How to run it

**Desktop app (easiest):** double-click **IDS App** on the Desktop, or
`IDSApp.exe` in the project folder. A window opens with five tabs. Close the
window to stop it. No browser and no server are needed. The first start takes a
few seconds, because the exe unpacks its Python runtime.

**Live Capture:** this tab needs one Python package (Scapy) and one Windows
driver (Npcap). See section 6b below.

**Notebooks:**

```
.venv\Scripts\python.exe -m jupyter notebook notebooks/ids_lab.ipynb
```

**Retrain everything:**

```
.venv\Scripts\python.exe src/run_partb.py
.venv\Scripts\python.exe src/run_partb2.py
```

**Leak check only:**

```
.venv\Scripts\python.exe src/preprocess.py --check
```

---

## 6b. Live Capture: what to install first

The **Live Capture** tab watches your own laptop. It reads the packets that go in
and out of one network card, groups them into connections, scores each
connection with the same model, and saves the attack connections in
`output/live_alerts.db`.

Two things must be on the laptop first:

| Needs | How to get it |
|---|---|
| Scapy (Python package) | `.venv\Scripts\python.exe -m pip install scapy` |
| Npcap (Windows packet driver) | Download from <https://npcap.com/#download> and install it. Tick **Install Npcap in WinPcap API-compatible Mode**. |

Then start the app as administrator: right-click `IDSApp.exe`, then choose
**Run as administrator**. Windows blocks packet capture for normal users.

If a piece is missing, the tab shows the install steps instead of a hidden
error. Press **Start capture** when it says the setup is ready.

What the tab shows: packets seen, connections scored, attack connections, and
normal connections. The table below lists saved attack connections, newest
first. Those numbers count up while you use the laptop normally: open a web
page, then look at the table.

---

---

## 7. How to show it in class (about 5 minutes)

1. Open the app. Point at the 4 cards on the Overview tab: 8,111 alerts, 50 malware samples,
   200 incidents.
2. Point at the severity and kill-chain stage bars. Say: most of this demo
   traffic is DoS, so most alerts land in Delivery.
3. Click **Alerts**. Set severity = critical, then stage = Reconnaissance.
   Say: the filters work on 8,000+ rows.
4. Click **Incidents**. One row = one attack alert plus one malware sample, with a
   risk score.
5. Click the **Predict** tab. Pick a CSV of NSL-KDD rows. Say: the trained model scores
   new rows, and each row gets a severity.
6. Click **Live Capture**, then **Start capture** (the app must run as
   administrator and Npcap must be installed). Open a web page in the browser.
   Say: the 4 cards count my own traffic, and the table shows the connections
   that the model calls an attack.
7. Say the honest limit: detection rate is about 0.61, so the system misses
   attacks. That is the main thing to improve.

A ready sample file is `data/raw/nsl_kdd/KDDTest+.txt`, but it has no header.
Make a CSV with the 41 feature columns as the header, or take rows from it and
add the header yourself.

---

## 8. Limits (say these, do not hide them)

- The saved alerts in `output/alerts.db` are **demo rows** made from NSL-KDD test
  rows. Only the Live Capture tab uses real traffic, and it sees this laptop
  alone, not the whole network.
- A live connection is turned into NSL-KDD features by a simple rule set. The
  counts over 2 seconds and the last 100 connections are matched, but fields
  from inside the payload stay 0. So the live scores are close to the test
  scores, not equal to them.
- Detection rate is about 0.61 on the test set. About 39% of attacks are missed.
- The multi-class model is weak (macro F1 about 0.49). The 4 attack families are
  hard to separate, and U2R has very few rows.
- Isolation Forest has a high macro F1 but makes more false alarms. It is not a
  replacement for the supervised model.
- The desktop app is a local demo tool for Windows only. It has no login.
- Live capture needs administrator rights. Most of the traffic is encrypted, so
  the app sees the packet headers only.
- Not built yet: `src/infer.py`, the AI report, the security report, user login.

---

## 9. Short glossary

- **Feature** — one input column, for example `src_bytes`.
- **Label** — the true answer for a row, for example `neptune`.
- **Leakage** — test information leaks into training, so results look too good.
- **Precision** — of the rows called attack, the share that really are attacks.
- **Recall / detection rate** — of the real attacks, the share the model finds.
- **False alarm rate** — of the normal rows, the share wrongly called attack.
- **Macro F1** — F1 averaged over classes, each class weighted the same.
- **Kill chain** — the stages of an attack, from scan to damage.
- **Correlation** — linking two signals into one incident.

---

## 10. Open questions you can answer in the report

- Why is recall low but precision high? (The model is cautious. It only calls a
  row an attack when it is sure.)
- Why does the multi-class model score badly? (Rare classes, and DoS/Probe look
  similar in a few features.)
- Why does Isolation Forest score high? (It learns only normal traffic, so it
  flags anything unusual. With `contamination=0.4` it flags a lot.)
- What would improve detection? (Better features, more U2R and R2L rows, a
  sequence model that sees several connections together.)
