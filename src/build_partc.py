import nbformat as nbf
from pathlib import Path

nb = nbf.v4.new_notebook()
cells = []

def md(text):
    cells.append(nbf.v4.new_markdown_cell(text))

def code(text):
    cells.append(nbf.v4.new_code_cell(text))

md("""# Part C — Kill-chain mapping, malware classifier, alert correlation, trend charts

**Course:** Information Security (Part A) + AI (Part B) + Part C integration

This notebook builds on the NSL-KDD work in `ids_lab.ipynb`:
- maps every NSL-KDD attack to a Cyber Kill Chain stage,
- trains a malware vs. goodware classifier on the public TUANDROMD dataset,
- correlates IDS alerts with malware verdicts in a SQLite database,
- and produces trend charts for the SOC dashboard.
""")

md("## C0 — Setup")
code("""import os, sys, sqlite3, json
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import joblib
from pathlib import Path

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (precision_score, recall_score, f1_score,
                             confusion_matrix, classification_report, accuracy_score)

RANDOM_STATE = 42
for _cand in [Path.cwd(), Path.cwd().parent, Path(r'D:\\ids_project')]:
    if (_cand / 'data' / 'raw' / 'nsl_kdd' / 'KDDTrain+.txt').exists():
        os.chdir(_cand); break
sys.path.insert(0, str(Path.cwd() / 'src'))
import killchain, correlate
os.makedirs('output', exist_ok=True)
os.makedirs('output/figures', exist_ok=True)
print('working dir:', os.getcwd())
""")

md("## C1 — Kill-chain mapping for NSL-KDD attacks")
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

ATTACK_MAP = {'normal': 'normal'}
for a in ['back','land','neptune','pod','smurf','teardrop','apache2','udpstorm','processtable','worm','mailbomb']:
    ATTACK_MAP[a] = 'DoS'
for a in ['satan','ipsweep','nmap','portsweep','mscan','saint']:
    ATTACK_MAP[a] = 'Probe'
for a in ['guess_passwd','ftp_write','imap','phf','multihop','warezmaster','warezclient','spy','xlock','xsnoop','snmpguess','snmpgetattack','httptunnel','sendmail','named']:
    ATTACK_MAP[a] = 'R2L'
for a in ['buffer_overflow','loadmodule','rootkit','perl','sqlattack','xterm','ps']:
    ATTACK_MAP[a] = 'U2R'

for df in (train, test):
    df['category'] = df['label'].map(ATTACK_MAP)
    df['stage'] = df['label'].map(lambda x: killchain.stage_for_label(x) if x != 'normal' else 'None')
    # category fallback for anything unmapped
    df.loc[df['stage'].isna(), 'stage'] = df.loc[df['stage'].isna(), 'category'].map(killchain.stage_for_category)

# show mapping table
mapping = (test[['label','category']].drop_duplicates()
           .assign(stage=lambda d: d['label'].map(killchain.stage_for_label))
           .sort_values(['stage','label']))
print(mapping.to_string(index=False))
print()
print('stage counts (test set):')
print(test['stage'].value_counts())
""")

code("""# chart: attacks per kill-chain stage (test set)
stage_counts = test[test['category'] != 'normal']['stage'].value_counts()
order = [s for s in killchain.KILL_CHAIN_ORDER if s in stage_counts.index]
stage_counts = stage_counts.reindex(order).fillna(0)

plt.figure(figsize=(8,4))
stage_counts.plot(kind='bar', color='steelblue')
plt.title('NSL-KDD test attacks by kill-chain stage')
plt.ylabel('connections')
plt.tight_layout()
plt.savefig('output/figures/c1_killchain_stages.png')
plt.show()
""")

md("## C2 — Malware classifier on public data (TUANDROMD)")
code("""mdf = pd.read_csv('data/raw/tunadromd/TUANDROMD.csv')
# drop the single all-NaN trailing row
mdf = mdf.dropna(how='all').reset_index(drop=True)
print('shape:', mdf.shape)
print('label counts:', mdf['Label'].value_counts().to_dict())

X = mdf.drop(columns=['Label'])
y = mdf['Label'].astype(int)

# simple median imputation for any remaining NaN
X = X.fillna(X.median())

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, random_state=RANDOM_STATE, stratify=y)

malware_clf = RandomForestClassifier(n_estimators=200, n_jobs=-1,
                                    class_weight='balanced', random_state=RANDOM_STATE)
malware_clf.fit(X_train, y_train)
pred = malware_clf.predict(X_test)
proba = malware_clf.predict_proba(X_test)[:, 1]

tn, fp, fn, tp = confusion_matrix(y_test, pred, labels=[0,1]).ravel()
metrics = {
    'accuracy': accuracy_score(y_test, pred),
    'precision': precision_score(y_test, pred, zero_division=0),
    'recall': recall_score(y_test, pred, zero_division=0),
    'f1': f1_score(y_test, pred, zero_division=0),
    'false_positive_rate': fp / (fp + tn) if (fp+tn) else 0.0,
    'true_positives': int(tp), 'false_positives': int(fp),
    'true_negatives': int(tn), 'false_negatives': int(fn),
}
print(json.dumps(metrics, indent=2))
print()
print(classification_report(y_test, pred, target_names=['goodware','malware'], zero_division=0))

joblib.dump(malware_clf, 'output/malware_clf.joblib')
import json as _j
with open('output/malware_features.json','w') as f:
    _j.dump(list(X.columns), f)
print('saved output/malware_clf.joblib')
""")

md("""**Note on the 99% accuracy:** TUANDROMD is an Android permission/API-call dataset
with a strong signal; a high score here is expected and does not imply the
model would generalise to unseen malware families or to PE/Windows samples.
Report the number, but do not claim a 99% real-world detection rate.
""")

code("""# confusion matrix figure
cm = confusion_matrix(y_test, pred, labels=[0,1])
plt.figure(figsize=(5,4))
sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
            xticklabels=['goodware','malware'], yticklabels=['goodware','malware'])
plt.xlabel('Predicted'); plt.ylabel('Actual')
plt.title('Malware classifier — confusion matrix')
plt.tight_layout()
plt.savefig('output/figures/c2_malware_cm.png')
plt.show()

# top features
imp = pd.Series(malware_clf.feature_importances_, index=X.columns).sort_values(ascending=False)
print('Top 10 features:')
print(imp.head(10))
imp.head(10)[::-1].plot(kind='barh', figsize=(7,4))
plt.title('Top 10 malware features')
plt.tight_layout()
plt.savefig('output/figures/c2_malware_features.png')
plt.show()
""")

md("## C3 — SQLite alert correlation layer")
code("""# load the trained binary IDS model
ids_model = joblib.load('output/ids_binary.joblib')

# build feature frame for test set (same as notebook)
drop_cols = ['label','difficulty','category','binary','stage']
# test currently has stage; keep original feature cols
X_test_ids = test.drop(columns=['label','difficulty','category','binary','stage'], errors='ignore')
# ensure same columns as training (recompute from raw test)
X_test_ids = test.drop(columns=['label','difficulty','category','binary','stage'], errors='ignore')

# predict
pred_ids = ids_model.predict(X_test_ids)
proba_ids = ids_model.predict_proba(X_test_ids)
attack_idx = list(ids_model.classes_).index('attack')
scores_ids = proba_ids[:, attack_idx]

# severity from kill-chain stage
def sev_for_row(row):
    st = killchain.stage_for_label(row['label']) if row['label'] != 'normal' else 'None'
    if st is None or (isinstance(st,float) and pd.isna(st)):
        st = killchain.stage_for_category(row.get('category','normal'))
    return st, killchain.severity_label(killchain.severity_for_stage(st))

# reset DB
db_path = 'output/alerts.db'
if Path(db_path).exists():
    Path(db_path).unlink()
conn = correlate.connect(db_path)
correlate.reset(conn)

# insert IDS alerts (only attacks) with synthetic timestamps
ts_list = correlate.seed_synthetic_time(len(test))
alert_ids = []
for i, (idx, row) in enumerate(test.iterrows()):
    if pred_ids[i] != 'attack':
        continue
    stage, sev = sev_for_row(row)
    aid = correlate.insert_alert(
        conn, ts=ts_list[i], prediction='attack',
        score=float(scores_ids[i]), stage=stage, severity=sev,
        src=f'10.0.0.{i % 254 + 1}', dst='10.0.0.1',
        protocol=row['protocol_type'], service=row['service'], flag=row['flag'])
    alert_ids.append(aid)

# insert a sample of malware verdicts
mal_ids = []
mal_probs = []
for j in range(50):
    p = float(proba[j])
    vid = correlate.insert_malware(conn, sample_id=f'sample_{j}',
                                   prediction='malware' if p >= 0.5 else 'goodware',
                                   probability=p)
    mal_ids.append(vid)
    mal_probs.append(p)

# pair alerts with malware verdicts BY STAGE (not by modulo index):
# distribute malware samples across kill-chain stages so each stage gets
# its own bucket of verdicts
all_stages = [s for s in killchain.KILL_CHAIN_ORDER if s not in ('None',)]
if 'Unknown' not in all_stages:
    all_stages = all_stages + ['Unknown']
stage_malware_ids = {s: [] for s in all_stages}
for idx, mid in enumerate(mal_ids):
    stage_malware_ids[all_stages[idx % len(all_stages)]].append(mid)
for s in all_stages:
    if not stage_malware_ids[s]:
        stage_malware_ids[s] = list(mal_ids)
stage_cursor = {s: 0 for s in all_stages}
mal_prob_by_id = {mid: mal_probs[i] for i, mid in enumerate(mal_ids)}

for aid in alert_ids[:200]:
    r = conn.execute('SELECT stage, score FROM ids_alerts WHERE id=?', (aid,)).fetchone()
    stage = r['stage']; sc = r['score'] if r['score'] is not None else 0.0
    if stage not in stage_malware_ids:
        stage_malware_ids[stage] = list(mal_ids)
        stage_cursor[stage] = 0
    sev_w = killchain.severity_for_stage(stage)
    # pick the next malware verdict for this stage (round-robin within bucket)
    bucket = stage_malware_ids[stage]
    mid = bucket[stage_cursor[stage] % len(bucket)]
    stage_cursor[stage] += 1
    mal_prob = mal_prob_by_id.get(mid, 0.0)
    # risk uses THIS alert's severity weight, attack score, and paired sample's prob
    risk = round(sev_w * float(sc) * float(mal_prob), 3)
    correlate.correlate(conn, alert_id=aid, malware_id=mid,
                        risk_score=risk,
                        note=f'{stage} alert correlated with malware sample')

print('alerts inserted:', len(alert_ids))
print('malware samples:', len(mal_ids))
print('correlated incidents:', conn.execute('SELECT COUNT(*) FROM correlated_incidents').fetchone()[0])
print()
print('alerts by stage:')
for r in correlate.alerts_by_stage(conn):
    print(' ', r)
conn.close()
""")

md("## C4 — Trend charts")
code("""conn = correlate.connect('output/alerts.db')

# alerts by stage
by_stage = correlate.alerts_by_stage(conn)
stages = [r['stage'] for r in by_stage]
counts = [r['n'] for r in by_stage]
plt.figure(figsize=(8,4))
plt.bar(stages, counts, color='tomato')
plt.title('Correlated IDS alerts by kill-chain stage')
plt.ylabel('alerts')
plt.xticks(rotation=20, ha='right')
plt.tight_layout()
plt.savefig('output/figures/c4_alerts_by_stage.png')
plt.show()

# alerts over time (hour buckets)
over_time = correlate.alerts_over_time(conn)
buckets = [r['bucket'] for r in over_time]
tcounts = [r['n'] for r in over_time]
plt.figure(figsize=(10,4))
plt.plot(buckets, tcounts, marker='o', linewidth=1)
plt.title('IDS alerts over time (hour buckets)')
plt.ylabel('alerts')
plt.xticks(rotation=45, ha='right', fontsize=7)
plt.tight_layout()
plt.savefig('output/figures/c4_alerts_over_time.png')
plt.show()

# top risk incidents
top = correlate.top_risk_incidents(conn, limit=10)
print('Top risk incidents:')
for r in top:
    print(' ', r)

# malware class distribution
mdf2 = pd.read_csv('data/raw/tunadromd/TUANDROMD.csv').dropna(how='all')
plt.figure(figsize=(5,4))
mdf2['Label'].value_counts().sort_index().plot(kind='bar', color=['green','red'])
plt.xticks([0,1], ['goodware','malware'], rotation=0)
plt.title('TUANDROMD class distribution')
plt.ylabel('samples')
plt.tight_layout()
plt.savefig('output/figures/c4_malware_dist.png')
plt.show()

conn.close()
print('Part C complete.')
""")

nb.cells = cells
out = Path(r'D:\ids_project\notebooks\part_c.ipynb')
out.parent.mkdir(parents=True, exist_ok=True)
with open(out, 'w', encoding='utf-8') as f:
    nbf.write(nb, f)
print('wrote', out)
