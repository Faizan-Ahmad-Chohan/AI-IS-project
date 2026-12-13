# Models

These files are copies of the trained models in `output/`.
The app reads `output/ids_binary.joblib`, so these copies are for reading and backup.

| File | What it does | Test-set result |
|---|---|---|
| `ids_binary.joblib` | Binary model: normal vs attack | precision 0.9672, recall 0.6113, F1 0.7491, FPR 0.0274 |
| `ids_multi.joblib` | 5-class model: normal, DoS, Probe, R2L, U2R | macro F1 0.4843 |
| `ids_multi_tuned.joblib` | Tuned 5-class model | macro F1 0.4906 |
| `malware_clf.joblib` | Malware vs benign on TUANDROMD | precision 0.9972, recall 0.9935, F1 0.9953, FPR 0.0111 |
| `malware_features.json` | Feature list for the malware model | — |

Confusion matrix, binary model (rows = true label):
- attack → attack: 7,845
- attack → normal: 4,988
- normal → attack: 266
- normal → normal: 9,445

Git ignores `*.joblib`, so these files stay on this laptop.
To rebuild them, run `src/build_notebook.py` and `src/build_partc.py`.
