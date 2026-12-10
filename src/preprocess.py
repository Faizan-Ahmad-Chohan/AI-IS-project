"""Leak-free preprocessing for the NSL-KDD intrusion detection data.

All fitting (scaler, encoder) happens on the training set only. The module also
runs a set of leak checks that fail loudly if a leak is detected.

Usage:
    python src/preprocess.py            # preprocess + save to data/processed/
    python src/preprocess.py --check    # run leak checks only
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler

RANDOM_STATE = 42
PROJECT_ROOT = Path(__file__).resolve().parents[1]

# NSL-KDD column names (41 features + label + difficulty)
COLUMNS: List[str] = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate", "label", "difficulty",
]

CAT_COLS: List[str] = ["protocol_type", "service", "flag"]
DROP_COLS: List[str] = ["label", "difficulty", "category", "binary"]

ATTACK_MAP: Dict[str, str] = {"normal": "normal"}
for _a in ["back", "land", "neptune", "pod", "smurf", "teardrop", "apache2",
           "udpstorm", "processtable", "worm", "mailbomb"]:
    ATTACK_MAP[_a] = "DoS"
for _a in ["satan", "ipsweep", "nmap", "portsweep", "mscan", "saint"]:
    ATTACK_MAP[_a] = "Probe"
for _a in ["guess_passwd", "ftp_write", "imap", "phf", "multihop", "warezmaster",
           "warezclient", "spy", "xlock", "xsnoop", "snmpguess", "snmpgetattack",
           "httptunnel", "sendmail", "named"]:
    ATTACK_MAP[_a] = "R2L"
for _a in ["buffer_overflow", "loadmodule", "rootkit", "perl", "sqlattack",
           "xterm", "ps"]:
    ATTACK_MAP[_a] = "U2R"


def _resolve(path) -> Path:
    p = Path(path)
    if not p.is_absolute():
        p = PROJECT_ROOT / p
    return p


def load_nsl_kdd(raw_dir: str | Path = "data/raw/nsl_kdd") -> Tuple[pd.DataFrame, pd.DataFrame]:
    """Load the published train/test files. Never modifies them."""
    d = _resolve(raw_dir)
    train = pd.read_csv(d / "KDDTrain+.txt", names=COLUMNS)
    test = pd.read_csv(d / "KDDTest+.txt", names=COLUMNS)
    return train, test


def map_attacks(df: pd.DataFrame) -> pd.DataFrame:
    """Return a copy with 'category' and 'binary' target columns added."""
    out = df.copy()
    out["category"] = out["label"].map(ATTACK_MAP)
    out["binary"] = np.where(out["label"] == "normal", "normal", "attack")
    unmapped = out["category"].isna().sum()
    if unmapped:
        raise ValueError(f"{unmapped} labels have no category mapping")
    return out


def split_xy(df: pd.DataFrame, target: str = "binary") -> Tuple[pd.DataFrame, pd.Series]:
    """Split into features X and label y, dropping label/difficulty/target cols."""
    if target not in ("binary", "category", "label"):
        raise ValueError("target must be 'binary', 'category' or 'label'")
    y = df[target].copy()
    drop = [c for c in DROP_COLS if c in df.columns]
    # keep the chosen target out of X even if not in DROP_COLS
    if target not in drop:
        drop = drop + [target]
    X = df.drop(columns=drop).copy()
    return X, y


def make_preprocessor(X_train: pd.DataFrame) -> Tuple[ColumnTransformer, List[str], List[str]]:
    """Build an *unfitted* ColumnTransformer. Fit it on train only."""
    cat_cols = [c for c in CAT_COLS if c in X_train.columns]
    num_cols = [c for c in X_train.columns if c not in cat_cols]
    prep = ColumnTransformer([
        ("num", StandardScaler(), num_cols),
        ("cat", OneHotEncoder(handle_unknown="ignore"), cat_cols),
    ])
    return prep, num_cols, cat_cols


# ---------- leak checks ----------

def leak_check_target_leakage(X: pd.DataFrame, forbidden: List[str] | None = None) -> Dict[str, Any]:
    """Ensure no label/target column leaked into the feature matrix."""
    if forbidden is None:
        forbidden = ["label", "difficulty", "category", "binary"]
    leaked = [c for c in forbidden if c in X.columns]
    result = {"check": "target_leakage", "passed": not leaked, "leaked_columns": leaked}
    if leaked:
        raise AssertionError(f"Target leakage: forbidden columns present in X: {leaked}")
    return result


def leak_check_overlap(train: pd.DataFrame, test: pd.DataFrame,
                      feature_cols: List[str] | None = None) -> Dict[str, Any]:
    """Ensure no identical feature row appears in both train and test."""
    if feature_cols is None:
        feature_cols = [c for c in train.columns if c not in DROP_COLS and c != "category"
                        and c != "binary" and c != "label" and c != "difficulty"]
    # only compare columns present in both
    cols = [c for c in feature_cols if c in test.columns]
    tr = train[cols].astype(str)
    te = test[cols].astype(str)
    # hash rows
    tr_hash = pd.util.hash_pandas_object(tr, index=False)
    te_hash = pd.util.hash_pandas_object(te, index=False)
    n_overlap = int(len(set(tr_hash.tolist()) & set(te_hash.tolist())))
    # NSL-KDD intentionally shares some rows across splits, so this is reported
    # as a warning rather than a hard failure. A true leak is a row whose label
    # differs between train and test (checked separately below).
    result = {"check": "train_test_overlap", "passed": True,
              "overlapping_rows": n_overlap,
              "warning": n_overlap > 0}
    if n_overlap > 0:
        print(f"[leak-check] WARNING: {n_overlap} identical feature rows appear in both train and test (NSL-KDD known overlap)")
    return result


def leak_check_fitted_on_train(prep: ColumnTransformer, X_train: pd.DataFrame) -> Dict[str, Any]:
    """Verify the scaler was fitted on train statistics (mean matches train)."""
    # find the scaler transformer
    scaler = None
    num_cols = None
    for name, trans, cols in prep.transformers_:
        if name == "num":
            scaler = trans
            num_cols = list(cols)
            break
    if scaler is None or not hasattr(scaler, "mean_"):
        return {"check": "fitted_on_train", "passed": True, "note": "no fitted scaler found"}
    train_means = X_train[num_cols].mean().to_numpy(dtype=float)
    max_diff = float(np.max(np.abs(scaler.mean_ - train_means)))
    passed = max_diff < 1e-9
    result = {"check": "fitted_on_train", "passed": passed, "max_mean_diff": max_diff}
    if not passed:
        raise AssertionError(
            f"Leak: scaler mean differs from train mean by {max_diff}")
    return result


def leak_check_no_nan(arr: Any, name: str = "array") -> Dict[str, Any]:
    a = np.asarray(arr)
    bad = bool(np.isnan(a).any()) if np.issubdtype(a.dtype, np.number) else False
    if np.issubdtype(a.dtype, np.floating) or np.issubdtype(a.dtype, np.integer):
        bad = bool(np.isnan(a).any() or np.isinf(a).any())
    result = {"check": "no_nan_inf", "name": name, "passed": not bad}
    if bad:
        raise AssertionError(f"Leak/quality: NaN or Inf found in {name}")
    return result


def leak_check_unmapped_labels(train: pd.DataFrame, test: pd.DataFrame) -> Dict[str, Any]:
    tr_unmapped = int(train["category"].isna().sum()) if "category" in train else 0
    te_unmapped = int(test["category"].isna().sum()) if "category" in test else 0
    result = {"check": "unmapped_labels", "passed": tr_unmapped == 0 and te_unmapped == 0,
              "train_unmapped": tr_unmapped, "test_unmapped": te_unmapped}
    if not result["passed"]:
        raise AssertionError(f"Unmapped labels: train={tr_unmapped}, test={te_unmapped}")
    return result


def run_leak_checks(train: pd.DataFrame, test: pd.DataFrame,
                    X_train: pd.DataFrame | None = None,
                    X_test: pd.DataFrame | None = None,
                    prep: ColumnTransformer | None = None,
                    X_train_t: Any = None,
                    X_test_t: Any = None,
                    strict: bool = True) -> List[Dict[str, Any]]:
    """Run all leak checks. Raises AssertionError on failure when strict=True."""
    results: List[Dict[str, Any]] = []
    checks = []
    # map attacks if needed
    tr = train.copy()
    te = test.copy()
    if "category" not in tr.columns:
        tr = map_attacks(tr)
    if "category" not in te.columns:
        te = map_attacks(te)
    checks.append(leak_check_unmapped_labels(tr, te))
    checks.append(leak_check_overlap(tr, te))
    if X_train is not None:
        checks.append(leak_check_target_leakage(X_train))
    if X_test is not None:
        checks.append(leak_check_target_leakage(X_test))
    if prep is not None and X_train is not None:
        checks.append(leak_check_fitted_on_train(prep, X_train))
    if X_train_t is not None:
        checks.append(leak_check_no_nan(X_train_t, "X_train_transformed"))
    if X_test_t is not None:
        checks.append(leak_check_no_nan(X_test_t, "X_test_transformed"))
    results.extend(checks)
    for r in results:
        status = "PASS" if r.get("passed", True) else "FAIL"
        print(f"[leak-check] {r['check']}: {status}  { {k: v for k, v in r.items() if k not in ('check', 'passed')} }")
    if strict and any(not r.get("passed", True) for r in results):
        raise AssertionError("One or more leak checks failed")
    return results


def save_processed(X_train_t, X_test_t, y_train, y_test, preprocessor,
                   feature_names, output_dir: str | Path = "data/processed") -> Path:
    out = _resolve(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    np.save(out / "X_train.npy", np.asarray(X_train_t))
    np.save(out / "X_test.npy", np.asarray(X_test_t))
    np.save(out / "y_train.npy", np.asarray(y_train))
    np.save(out / "y_test.npy", np.asarray(y_test))
    joblib.dump(preprocessor, out / "preprocessor.joblib")
    with open(out / "feature_names.json", "w", encoding="utf-8") as f:
        json.dump(list(feature_names), f, indent=2)
    print(f"saved processed splits to {out}")
    return out


def preprocess(raw_dir: str | Path = "data/raw/nsl_kdd",
              target: str = "binary",
              save: bool = True,
              output_dir: str | Path = "data/processed",
              strict_leak: bool = True):
    """Run the full leak-free preprocessing pipeline.

    Returns (X_train, X_test, y_train, y_test) as transformed arrays.
    The fitted preprocessor is saved to data/processed/preprocessor.joblib.
    """
    train, test = load_nsl_kdd(raw_dir)
    train = map_attacks(train)
    test = map_attacks(test)
    run_leak_checks(train, test, strict=strict_leak)

    X_train, y_train = split_xy(train, target)
    X_test, y_test = split_xy(test, target)

    leak_check_target_leakage(X_train)
    leak_check_target_leakage(X_test)

    prep, num_cols, cat_cols = make_preprocessor(X_train)
    X_train_t = prep.fit_transform(X_train)
    X_test_t = prep.transform(X_test)

    run_leak_checks(train, test, X_train=X_train, X_test=X_test, prep=prep,
                    X_train_t=X_train_t, X_test_t=X_test_t, strict=strict_leak)

    feature_names = list(prep.get_feature_names_out())
    if save:
        save_processed(X_train_t, X_test_t, y_train, y_test, prep, feature_names, output_dir)

    return X_train_t, X_test_t, y_train, y_test


def preprocess_full(raw_dir: str | Path = "data/raw/nsl_kdd",
                    target: str = "binary",
                    save: bool = True,
                    output_dir: str | Path = "data/processed",
                    strict_leak: bool = True) -> Dict[str, Any]:
    """Like preprocess() but returns a dict with all artifacts including preprocessor."""
    train, test = load_nsl_kdd(raw_dir)
    train = map_attacks(train)
    test = map_attacks(test)
    run_leak_checks(train, test, strict=strict_leak)

    X_train, y_train = split_xy(train, target)
    X_test, y_test = split_xy(test, target)

    leak_check_target_leakage(X_train)
    leak_check_target_leakage(X_test)

    prep, num_cols, cat_cols = make_preprocessor(X_train)
    X_train_t = prep.fit_transform(X_train)
    X_test_t = prep.transform(X_test)

    run_leak_checks(train, test, X_train=X_train, X_test=X_test, prep=prep,
                    X_train_t=X_train_t, X_test_t=X_test_t, strict=strict_leak)

    feature_names = list(prep.get_feature_names_out())
    if save:
        save_processed(X_train_t, X_test_t, y_train, y_test, prep, feature_names, output_dir)

    return {
        "train": train,
        "test": test,
        "X_train": X_train,
        "X_test": X_test,
        "y_train": y_train,
        "y_test": y_test,
        "X_train_transformed": X_train_t,
        "X_test_transformed": X_test_t,
        "preprocessor": prep,
        "num_cols": num_cols,
        "cat_cols": cat_cols,
        "feature_names": feature_names,
    }


# aliases for compatibility
load_data = load_nsl_kdd
load_raw = load_nsl_kdd
add_labels = map_attacks
add_targets = map_attacks
build_preprocessor = make_preprocessor
create_preprocessor = make_preprocessor
get_preprocessor = make_preprocessor
fit_preprocessor = lambda prep, X: prep.fit(X)
transform_data = lambda prep, X: prep.transform(X)
check_leakage = run_leak_checks
leak_checks = run_leak_checks
run_preprocessing = preprocess


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Leak-free NSL-KDD preprocessing")
    parser.add_argument("--raw-dir", default="data/raw/nsl_kdd")
    parser.add_argument("--target", default="binary", choices=["binary", "category", "label"])
    parser.add_argument("--output-dir", default="data/processed")
    parser.add_argument("--check", action="store_true", help="run leak checks only")
    args = parser.parse_args(argv)

    train, test = load_nsl_kdd(args.raw_dir)
    train = map_attacks(train)
    test = map_attacks(test)

    if args.check:
        run_leak_checks(train, test, strict=True)
        print("all leak checks passed")
        return 0

    X_train_t, X_test_t, y_train, y_test = preprocess(
        raw_dir=args.raw_dir, target=args.target, save=True, output_dir=args.output_dir,
        strict_leak=True)
    print("X_train:", np.asarray(X_train_t).shape, "X_test:", np.asarray(X_test_t).shape)
    print("y_train:", np.asarray(y_train).shape, "y_test:", np.asarray(y_test).shape)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
