import os, time
from pathlib import Path
os.chdir(r'D:\ids_project')
print('cwd', os.getcwd(), flush=True)

import numpy as np, pandas as pd, joblib
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import f1_score, confusion_matrix, accuracy_score
from sklearn.model_selection import GridSearchCV, StratifiedKFold
from sklearn.feature_selection import mutual_info_classif
import matplotlib
matplotlib.use('Agg')

COLUMNS = ['duration','protocol_type','service','flag','src_bytes','dst_bytes',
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
for a in ['back','land','neptune','pod','smurf','teardrop','apache2','udpstorm','processtable','worm','mailbomb']: ATTACK_MAP[a]='DoS'
for a in ['satan','ipsweep','nmap','portsweep','mscan','saint']: ATTACK_MAP[a]='Probe'
for a in ['guess_passwd','ftp_write','imap','phf','multihop','warezmaster','warezclient','spy','xlock','xsnoop','snmpguess','snmpgetattack','httptunnel','sendmail','named']: ATTACK_MAP[a]='R2L'
for a in ['buffer_overflow','loadmodule','rootkit','perl','sqlattack','xterm','ps']: ATTACK_MAP[a]='U2R'

for df in (train, test):
    df['category'] = df['label'].map(ATTACK_MAP)
    df['binary'] = np.where(df['label']=='normal','normal','attack')

drop_cols=['label','difficulty','category','binary']
X_train=train.drop(columns=drop_cols); X_test=test.drop(columns=drop_cols)
cat_cols=['protocol_type','service','flag']
num_cols=[c for c in X_train.columns if c not in cat_cols]
prep=ColumnTransformer([('num',StandardScaler(),num_cols),('cat',OneHotEncoder(handle_unknown='ignore'),cat_cols)])
y_train,y_test=train['binary'],test['binary']
y_train_m,y_test_m=train['category'],test['category']

# base binary RF
rf_bin=Pipeline([('prep',prep),('clf',RandomForestClassifier(n_estimators=100,n_jobs=-1,random_state=42))])
t=time.time(); rf_bin.fit(X_train,y_train); print('base binary fit', round(time.time()-t,1), flush=True)

# B1
print('B1 start', flush=True)
from imblearn.over_sampling import SMOTE
sm=SMOTE(random_state=42)
Xr,yr=sm.fit_resample(prep.fit_transform(X_train), y_train)
print('smote done', yr.value_counts().to_dict(), flush=True)
pipe_bw=Pipeline([('prep',prep),('clf',RandomForestClassifier(n_estimators=100,n_jobs=-1,class_weight='balanced',random_state=42))])
pipe_bw.fit(X_train,y_train)
print('B1 done', flush=True)

# B2
print('B2 start', flush=True)
param_grid={'clf__n_estimators':[100,200],'clf__max_depth':[None,20],'clf__min_samples_split':[2,5]}
gs=GridSearchCV(Pipeline([('prep',prep),('clf',RandomForestClassifier(n_jobs=-1,random_state=42))]),
    param_grid, cv=StratifiedKFold(n_splits=3,shuffle=True,random_state=42),
    scoring='f1_macro', n_jobs=1, verbose=1)
t=time.time(); gs.fit(X_train,y_train_m); print('B2 done', round(time.time()-t,1), 'best', gs.best_params_, flush=True)
best_multi=gs.best_estimator_
joblib.dump(best_multi, 'output/ids_multi_tuned.joblib')

# B3
print('B3 start', flush=True)
mi=mutual_info_classif(X_train[num_cols], y_train_m, random_state=42)
mi_series=pd.Series(mi,index=num_cols).sort_values(ascending=False)
top20=list(mi_series.head(20).index)
Xtr20=X_train[top20]; Xte20=X_test[top20]
prep20=ColumnTransformer([('num',StandardScaler(),top20)])
pipe20=Pipeline([('prep',prep20),('clf',RandomForestClassifier(n_estimators=100,n_jobs=-1,random_state=42))])
t=time.time(); pipe20.fit(Xtr20,y_train_m); print('B3 fit', round(time.time()-t,1), flush=True)
pred20=pipe20.predict(Xte20)
print('B3 macroF1', round(f1_score(y_test_m,pred20,average='macro'),4), flush=True)

# B4
print('B4 start', flush=True)
Xtr_normal=X_train[train['binary'].values=='normal']
prep_iso=prep
t=time.time(); Xtr_n=prep_iso.fit_transform(Xtr_normal); print('prep fit', round(time.time()-t,1), flush=True)
Xte_all=prep_iso.transform(X_test)
iso=IsolationForest(n_estimators=200,contamination=0.4,random_state=42,n_jobs=-1)
t=time.time(); iso.fit(Xtr_n); print('iso fit', round(time.time()-t,1), flush=True)
iso_pred=iso.predict(Xte_all)
iso_label=np.where(iso_pred==-1,'attack','normal')
print('B4 done', flush=True)

# B5
print('B5 start', flush=True)
rng=np.random.default_rng(42)
for nl in [0.0,0.05,0.1,0.2]:
    Xn=X_test.copy()
    if nl>0:
        Xn[num_cols]=Xn[num_cols]+rng.normal(0,nl,size=Xn[num_cols].shape)*(X_test[num_cols].std().values)
    pred_n=rf_bin.predict(Xn)
    tn,fp,fn,tp=confusion_matrix(y_test,pred_n,labels=['normal','attack']).ravel()
    print(f'  noise={nl}: detection={tp/(tp+fn):.3f} false_alarm={fp/(fp+tn):.3f}', flush=True)
print('B5 done', flush=True)

# B7
print('B7 start', flush=True)
multi=Pipeline([('prep',prep),('clf',RandomForestClassifier(n_estimators=100,n_jobs=-1,random_state=42))])
multi.fit(X_train,y_train_m); pred_m=multi.predict(X_test)
summary=pd.DataFrame([
 {'run':'RF binary (base)','macro_f1':f1_score(y_test,rf_bin.predict(X_test),average='macro')},
 {'run':'RF binary (balanced)','macro_f1':f1_score(y_test,pipe_bw.predict(X_test),average='macro')},
 {'run':'RF multi (base)','macro_f1':f1_score(y_test_m,pred_m,average='macro')},
 {'run':'RF multi (tuned)','macro_f1':f1_score(y_test_m,best_multi.predict(X_test),average='macro')},
 {'run':'RF multi (top20)','macro_f1':f1_score(y_test_m,pred20,average='macro')},
 {'run':'IsolationForest','macro_f1':f1_score(y_test,iso_label,average='macro')},
]).round(4)
print(summary.to_string(index=False), flush=True)
summary.to_csv('output/model_comparison.csv',index=False)
print('ALL DONE', flush=True)
