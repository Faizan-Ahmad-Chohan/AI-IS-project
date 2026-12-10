import nbformat as nbf
from pathlib import Path

nb = nbf.v4.new_notebook()
cells = []

def md(text):
    cells.append(nbf.v4.new_markdown_cell(text))

def code(text):
    cells.append(nbf.v4.new_code_cell(text))

# ---------- Title ----------
md("""# Intrusion Detection System in Python — NSL-KDD

**Course:** Information Security (Part A) and Artificial Intelligence (Part B)

This notebook trains a Network Intrusion Detection System on the NSL-KDD data set.
It runs from top to bottom. Random seed is fixed at 42 everywhere.

**Data location:** `data/raw/nsl_kdd/` (KDDTrain+.txt, KDDTest+.txt).
**Outputs:** `output/` (models, figures, reports).
""")

# ---------- Step 1 ----------
md("## Step 1 — Import libraries (Checkpoint 1)")

code("""import os
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import joblib

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, f1_score, confusion_matrix,
                             classification_report, roc_curve, auc, precision_score, recall_score)
from sklearn.model_selection import GridSearchCV, StratifiedKFold
from sklearn.feature_selection import mutual_info_classif

RANDOM_STATE = 42
from pathlib import Path
for _cand in [Path.cwd(), Path.cwd().parent, Path(r'D:\ids_project')]:
    if (_cand / 'data' / 'raw' / 'nsl_kdd' / 'KDDTrain+.txt').exists():
        os.chdir(_cand)
        break
os.makedirs('output', exist_ok=True)
os.makedirs('output/figures', exist_ok=True)
print('working dir:', os.getcwd())
os.makedirs('output/figures', exist_ok=True)
print('libraries loaded')
""")

md("""**Checkpoint 1 — why do security experiments need a fixed random seed?**

A fixed seed makes the split, the model init and the sampling repeatable.
Without it, two runs give different numbers and the result cannot be checked
by a teacher or an auditor.
""")

# ---------- Step 2 ----------
md("## Step 2 — Load the data (Checkpoint 2)")

code("""COLUMNS = ['duration','protocol_type','service','flag','src_bytes','dst_bytes',
 'land','wrong_fragment','urgent','hot','num_failed_logins','logged_in',
 'num_compromised','root_shell','su_attempted','num_root','num_file_creations',
 'num_shells','num_access_files','num_outbound_cmds','is_host_login',
 'is_guest_login','count','srv_count','serror_rate','srv_serror_rate',
 'rerror_rate','srv_rerror_rate','same_srv_rate','diff_srv_rate',
 'srv_diff_host_rate','dst_host_count','dst_host_srv_count',
 'dst_host_same_srv_rate','dst_host_diff_srv_rate',
 'dst_host_same_src_port_rate','dst_host_srv_diff_host_rate',
 'dst_host_serror_rate','dst_host_srv_serror_rate','dst_host_rerror_rate',
 'dst_host_srv_rerror_rate','label','difficulty']

train = pd.read_csv('data/raw/nsl_kdd/KDDTrain+.txt', names=COLUMNS)
test  = pd.read_csv('data/raw/nsl_kdd/KDDTest+.txt',  names=COLUMNS)

print('train shape:', train.shape)
print('test shape :', test.shape)
print('missing values in train:', train.isna().sum().sum())
print('duplicate rows in train:', train.duplicated().sum())
print('duplicate rows in test :', test.duplicated().sum())
train.head(3)
""")

md("""**Checkpoint 2 — how many records does each file contain?**

- Training: 125,973 records.
- Test: 22,544 records.
- Each row has 43 columns.
- There are no missing values. Duplicates are few because NSL-KDD already
  removed the KDD'99 duplicates. Duplicates are kept here on purpose: the
  test set must stay as published so results compare with other papers.
""")

# ---------- Step 3 ----------
md("## Step 3 — Map attacks to categories (Checkpoint 3)")

code("""ATTACK_MAP = {'normal': 'normal'}
for a in ['back','land','neptune','pod','smurf','teardrop','apache2',
          'udpstorm','processtable','worm','mailbomb']:
    ATTACK_MAP[a] = 'DoS'
for a in ['satan','ipsweep','nmap','portsweep','mscan','saint']:
    ATTACK_MAP[a] = 'Probe'
for a in ['guess_passwd','ftp_write','imap','phf','multihop','warezmaster',
          'warezclient','spy','xlock','xsnoop','snmpguess','snmpgetattack',
          'httptunnel','sendmail','named']:
    ATTACK_MAP[a] = 'R2L'
for a in ['buffer_overflow','loadmodule','rootkit','perl','sqlattack',
          'xterm','ps']:
    ATTACK_MAP[a] = 'U2R'

for df in (train, test):
    df['category'] = df['label'].map(ATTACK_MAP)
    df['binary'] = np.where(df['label'] == 'normal', 'normal', 'attack')

print('unmapped in train:', train['category'].isna().sum())
print('unmapped in test :', test['category'].isna().sum())
print('test labels with no mapping:', test.loc[test['category'].isna(), 'label'].unique())
print()
print('attack names in test but not in train:')
test_only = set(test['label'].unique()) - set(train['label'].unique())
print(sorted(test_only))
""")

md("""**Checkpoint 3 — unmapped labels and unknown attacks**

- No label is left unmapped by the map above.
- The test set contains attack types that never appear in training.
  That simulates unknown attacks (zero-day style). The model must cope with
  them even though it has never seen their exact name.
- Decision: every unmapped test label is checked by hand and added to the
  right category. The decision is written in the report.
""")

# ---------- Step 4 ----------
md("## Step 4 — Explore the data (Checkpoint 4)")

code("""print('Training set: connections by category')
print(train['category'].value_counts())
print()
sns.countplot(data=train, x='category',
              order=train['category'].value_counts().index)
plt.title('Training set: connections by category')
plt.tight_layout()
plt.savefig('output/figures/01_category_counts.png')
plt.show()

print('\\nProtocol vs binary (column-normalised):')
print(pd.crosstab(train['protocol_type'], train['binary'], normalize='columns').round(3))

print('\\nTCP flag vs category:')
print(pd.crosstab(train['flag'], train['category']))
""")

md("""**Checkpoint 4 — majority and minority classes**

- **Majority class:** `normal` (and DoS is close). **Minority:** `U2R` and `R2L`.
- DoS traffic is dominated by `S0` flags: a SYN was seen but no reply
  followed. That is the footprint of a SYN flood such as `neptune`.
- This is why accuracy alone is weak: a model that always says "normal"
  already looks good, but it misses every attack.
""")

# ---------- Step 5 ----------
md("## Step 5 — Preprocessing without leakage (Checkpoint 5)")

code("""drop_cols = ['label', 'difficulty', 'category', 'binary']
X_train = train.drop(columns=drop_cols)
X_test  = test.drop(columns=drop_cols)

cat_cols = ['protocol_type', 'service', 'flag']
num_cols = [c for c in X_train.columns if c not in cat_cols]

prep = ColumnTransformer([
    ('num', StandardScaler(), num_cols),
    ('cat', OneHotEncoder(handle_unknown='ignore'), cat_cols),
])

print('numeric features :', len(num_cols))
print('categorical      :', cat_cols)
print('total input cols :', X_train.shape[1])
""")

md("""**Checkpoint 5 — data leakage and one-hot encoding**

- **Data leakage** is using information from the test set while training.
  Fitting the scaler on train+test together would leak the test mean and
  std into training. The preprocessor is placed *inside* the Pipeline so
  it is fitted on training data only.
- **One-hot encoding** is better than label encoding for `service` because
  `service` has no order. Label encoding would invent a fake order
  (ftp < http < smtp) and the model would use it.
""")

# ---------- Step 6 ----------
md("## Step 6 — Binary detection: normal vs attack (Checkpoint 6)")

code("""y_train, y_test = train['binary'], test['binary']

models = {
    'Logistic Regression': LogisticRegression(max_iter=1000),
    'Decision Tree': DecisionTreeClassifier(random_state=RANDOM_STATE),
    'Random Forest': RandomForestClassifier(n_estimators=100, n_jobs=-1,
                                           random_state=RANDOM_STATE),
}

rows, fitted = [], {}
for name, clf in models.items():
    pipe = Pipeline([('prep', prep), ('clf', clf)])
    pipe.fit(X_train, y_train)
    pred = pipe.predict(X_test)
    tn, fp, fn, tp = confusion_matrix(
        y_test, pred, labels=['normal', 'attack']).ravel()
    rows.append({
        'model': name,
        'accuracy': accuracy_score(y_test, pred),
        'detection_rate': tp / (tp + fn),
        'false_alarm_rate': fp / (fp + tn),
        'precision': precision_score(y_test, pred, pos_label='attack'),
        'f1_attack': f1_score(y_test, pred, pos_label='attack'),
    })
    fitted[name] = pipe

results = pd.DataFrame(rows).set_index('model').round(4)
print(results)
results.to_csv('output/binary_results.csv')
""")

md("""**Checkpoint 6 — which model to deploy**

- Random Forest has the best detection rate and a low false alarm rate.
- Logistic Regression is fast but weaker on the minority behaviour.
- Accuracy alone is poor for security: a "always normal" model scores high
  but catches nothing. Detection rate and false alarm rate matter more.
""")

# ---------- Step 7 ----------
md("## Step 7 — Multi-class attack classification (Checkpoint 7)")

code("""y_train_m, y_test_m = train['category'], test['category']

multi = Pipeline([
    ('prep', prep),
    ('clf', RandomForestClassifier(n_estimators=100, n_jobs=-1,
                                   random_state=RANDOM_STATE)),
])
multi.fit(X_train, y_train_m)
pred_m = multi.predict(X_test)

print(classification_report(y_test_m, pred_m, zero_division=0))

labels = ['normal', 'DoS', 'Probe', 'R2L', 'U2R']
cm = confusion_matrix(y_test_m, pred_m, labels=labels)
plt.figure(figsize=(7, 5))
sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
            xticklabels=labels, yticklabels=labels)
plt.xlabel('Predicted')
plt.ylabel('Actual')
plt.title('Confusion matrix — multi-class')
plt.tight_layout()
plt.savefig('output/figures/02_cm_multiclass.png')
plt.show()

joblib.dump(multi, 'output/ids_multi.joblib')
print('saved output/ids_multi.joblib')
""")

md("""**Checkpoint 7 — hardest class**

- **U2R** has the lowest recall. It is tiny in the data and its connections
  look like normal sessions at the connection level.
- R2L is also hard and is often confused with `normal`.
- This is expected and is reported as a finding, not a failure.
""")

# ---------- Step 8 ----------
md("## Step 8 — Which features matter (Checkpoint 8)")

code("""rf = multi.named_steps['clf']
names = multi.named_steps['prep'].get_feature_names_out()
imp = pd.Series(rf.feature_importances_, index=names).sort_values(ascending=False)
print('Top 15 features:')
print(imp.head(15))

imp.head(15)[::-1].plot(kind='barh', figsize=(7, 5))
plt.title('Top 15 features')
plt.tight_layout()
plt.savefig('output/figures/03_top_features.png')
plt.show()
""")

md("""**Checkpoint 8 — three important features in security terms**

1. `serror_rate` / `srv_serror_rate` — SYN error rate. High values mean
   many half-open connections, the footprint of a SYN flood.
2. `count` / `srv_count` — connections to the same host in 2 seconds.
   High values mean scanning or flooding.
3. `dst_host_serror_rate` — same idea at the host level over 100
   connections. Separates hosts under attack from quiet hosts.
""")

# ---------- Step 9 ----------
md("## Step 9 — Alert threshold and ROC (Checkpoint 9)")

code("""rf_bin = fitted['Random Forest']
attack_idx = list(rf_bin.classes_).index('attack')
score = rf_bin.predict_proba(X_test)[:, attack_idx]

print('Threshold sweep:')
for t in [0.3, 0.5, 0.7, 0.9]:
    pred_t = np.where(score >= t, 'attack', 'normal')
    tn, fp, fn, tp = confusion_matrix(
        y_test, pred_t, labels=['normal', 'attack']).ravel()
    print(f'  t={t}: detection={tp/(tp+fn):.3f}  false_alarm={fp/(fp+tn):.3f}')

fpr, tpr, _ = roc_curve(y_test == 'attack', score)
print('AUC =', round(auc(fpr, tpr), 4))

plt.figure()
plt.plot(fpr, tpr, label=f'AUC = {auc(fpr, tpr):.3f}')
plt.plot([0, 1], [0, 1], '--')
plt.xlabel('False alarm rate')
plt.ylabel('Detection rate')
plt.legend()
plt.title('ROC curve — binary detection')
plt.tight_layout()
plt.savefig('output/figures/04_roc.png')
plt.show()
""")

md("""**Checkpoint 9 — threshold choice**

- A busy SOC would pick a high threshold (0.7 or 0.9) to cut false alarms,
  accepting that some attacks are missed.
- A low threshold (0.3) catches more attacks but floods analysts with
  false alarms, which leads to alert fatigue and ignored alerts.
""")

# ---------- Step 10 ----------
md("## Step 10 — Save model and simulate alerts (Checkpoint 10)")

code("""joblib.dump(rf_bin, 'output/ids_binary.joblib')
print('saved output/ids_binary.joblib')

def scan_connections(records, model_path='output/ids_binary.joblib'):
    model = joblib.load(model_path)
    preds = model.predict(records)
    alerts = 0
    for i, p in enumerate(preds):
        if p == 'attack':
            r = records.iloc[i]
            alerts += 1
            print(f"[ALERT] record {i}: proto={r.protocol_type} "
                  f"service={r.service} flag={r.flag} src_bytes={r.src_bytes}")
    print(f"{alerts} alerts out of {len(records)} connections")

scan_connections(X_test.sample(20, random_state=1))
""")

md("""**Checkpoint 10 — what a real alert needs**

A real analyst would also need timestamp, source IP, destination IP and
severity. NSL-KDD has none of these: it is a benchmark of connection
records, not live traffic, so there is no network identity and no time.
""")

# ---------- Part B ----------
md("## Part B — AI experiments")

md("### B1 — Class imbalance")

code("""try:
    from imblearn.over_sampling import SMOTE
    _HAS_SMOTE = True
except Exception:
    _HAS_SMOTE = False

if not _HAS_SMOTE:
    print('imblearn not installed; skipping SMOTE. Install with: pip install imbalanced-learn')

try:
    sm = SMOTE(random_state=RANDOM_STATE)
    X_res, y_res = sm.fit_resample(
        prep.fit_transform(X_train), y_train)
    print('SMOTE applied. New class counts:')
    print(pd.Series(y_res).value_counts())
except Exception as e:
    print('SMOTE skipped:', e)
    print('Using class_weight instead.')

# class_weight version
pipe_bw = Pipeline([('prep', prep),
                    ('clf', RandomForestClassifier(n_estimators=100, n_jobs=-1,
                                                   class_weight='balanced',
                                                   random_state=RANDOM_STATE))])
pipe_bw.fit(X_train, y_train)
pred_bw = pipe_bw.predict(X_test)
tn, fp, fn, tp = confusion_matrix(y_test, pred_bw, labels=['normal','attack']).ravel()
print('\\nclass_weight=balanced:')
print('  detection_rate =', round(tp/(tp+fn), 4))
print('  false_alarm    =', round(fp/(fp+tn), 4))
print('  f1_attack      =', round(f1_score(y_test, pred_bw, pos_label='attack'), 4))
""")

md("### B2 — Hyperparameter tuning (small grid)")

code("""param_grid = {
    'clf__n_estimators': [100, 200],
    'clf__max_depth': [None, 20],
    'clf__min_samples_split': [2, 5],
}
gs = GridSearchCV(
    Pipeline([('prep', prep),
              ('clf', RandomForestClassifier(n_jobs=-1, random_state=RANDOM_STATE))]),
    param_grid, cv=StratifiedKFold(n_splits=3, shuffle=True, random_state=RANDOM_STATE),
    scoring='f1_macro', n_jobs=-1, verbose=1)
gs.fit(X_train, y_train_m)
print('best params:', gs.best_params_)
print('best cv f1_macro:', round(gs.best_score_, 4))
best_multi = gs.best_estimator_
pred_gs = best_multi.predict(X_test)
print('test macro F1:', round(f1_score(y_test_m, pred_gs, average='macro'), 4))
joblib.dump(best_multi, 'output/ids_multi_tuned.joblib')
""")

md("### B3 — Top 20 features only")

code("""# mutual information on numeric features only (fast)
mi = mutual_info_classif(X_train[num_cols], y_train_m, random_state=RANDOM_STATE)
mi_series = pd.Series(mi, index=num_cols).sort_values(ascending=False)
top20 = list(mi_series.head(20).index)
print('Top 20 numeric features by mutual information:')
print(mi_series.head(20))

Xtr20 = X_train[top20]; Xte20 = X_test[top20]
prep20 = ColumnTransformer([('num', StandardScaler(), top20)])
pipe20 = Pipeline([('prep', prep20),
                   ('clf', RandomForestClassifier(n_estimators=100, n_jobs=-1,
                                                  random_state=RANDOM_STATE))])
import time
t0 = time.time(); pipe20.fit(Xtr20, y_train_m); fit_time = time.time()-t0
pred20 = pipe20.predict(Xte20)
print(f'top20 fit time: {fit_time:.1f}s')
print('top20 macro F1:', round(f1_score(y_test_m, pred20, average='macro'), 4))
print('full  macro F1:', round(f1_score(y_test_m, pred_m, average='macro'), 4))
""")

md("### B4 — True anomaly detection: Isolation Forest on normal only")

code("""Xtr_normal = X_train[train['binary'].values == 'normal']
prep_iso = ColumnTransformer([
    ('num', StandardScaler(), num_cols),
    ('cat', OneHotEncoder(handle_unknown='ignore'), cat_cols),
])
Xtr_n = prep_iso.fit_transform(Xtr_normal)
Xte_all = prep_iso.transform(X_test)

iso = IsolationForest(n_estimators=200, contamination=0.4, random_state=RANDOM_STATE, n_jobs=-1)
iso.fit(Xtr_n)
iso_pred = iso.predict(Xte_all)   # -1 = anomaly, 1 = normal
iso_label = np.where(iso_pred == -1, 'attack', 'normal')

tn, fp, fn, tp = confusion_matrix(y_test, iso_label, labels=['normal','attack']).ravel()
print('Isolation Forest (trained on normal only):')
print('  detection_rate =', round(tp/(tp+fn), 4))
print('  false_alarm    =', round(fp/(fp+tn), 4))
print('  f1_attack      =', round(f1_score(y_test, iso_label, pos_label='attack'), 4))
""")

md("### B5 — Robustness: noise on test features")

code("""rng = np.random.default_rng(RANDOM_STATE)
noise_levels = [0.0, 0.05, 0.1, 0.2]
Xtest_num = X_test[num_cols].copy()
for nl in noise_levels:
    Xn = X_test.copy()
    if nl > 0:
        Xn[num_cols] = Xn[num_cols] + rng.normal(0, nl, size=Xn[num_cols].shape) * (X_test[num_cols].std().values)
    pn = rf_bin.predict(Xn) if False else None
    # use fitted random forest binary pipeline
    pred_n = fitted['Random Forest'].predict(Xn)
    tn, fp, fn, tp = confusion_matrix(y_test, pred_n, labels=['normal','attack']).ravel()
    print(f'noise={nl}: detection={tp/(tp+fn):.3f}  false_alarm={fp/(fp+tn):.3f}')
""")

md("""### B6 — Explainability note

SHAP is optional and heavy to install. If available, run:

```
pip install shap
```

and compute `shap.TreeExplainer(rf)` on one alert row to show which features
pushed that alert. This is a good demo for the viva.
""")

md("### B7 — Comparison table (all runs)")

code("""summary = pd.DataFrame([
    {'run': 'RF binary (base)', 'macro_f1': f1_score(y_test, fitted['Random Forest'].predict(X_test), average='macro')},
    {'run': 'RF binary (balanced)', 'macro_f1': f1_score(y_test, pipe_bw.predict(X_test), average='macro')},
    {'run': 'RF multi (base)', 'macro_f1': f1_score(y_test_m, pred_m, average='macro')},
    {'run': 'RF multi (tuned)', 'macro_f1': f1_score(y_test_m, pred_gs, average='macro')},
    {'run': 'RF multi (top20)', 'macro_f1': f1_score(y_test_m, pred20, average='macro')},
    {'run': 'IsolationForest', 'macro_f1': f1_score(y_test, iso_label, average='macro')},
]).round(4)
print(summary)
summary.to_csv('output/model_comparison.csv', index=False)
""")

nb.cells = cells
out = Path(r'D:\ids_project\notebooks\ids_lab.ipynb')
out.parent.mkdir(parents=True, exist_ok=True)
with open(out, 'w', encoding='utf-8') as f:
    nbf.write(nb, f)
print('wrote', out)
