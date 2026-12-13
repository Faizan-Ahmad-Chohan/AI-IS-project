"""Score NSL-KDD rows with the saved binary model.

Usage:
    python src/infer.py path/to/rows.csv [--out scored.csv] [--model output/ids_binary.joblib]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import joblib
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    from live_capture import FEATURES
except Exception:
    FEATURES = [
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
        "dst_host_srv_rerror_rate",
    ]


def severity_for(score: float) -> str:
    if score >= 0.90:
        return "critical"
    if score >= 0.70:
        return "high"
    if score >= 0.40:
        return "medium"
    return "low"


def load_model(path: Path):
    return joblib.load(path)


def score(df: pd.DataFrame, model) -> pd.DataFrame:
    missing = [c for c in FEATURES if c not in df.columns]
    if missing:
        raise ValueError("missing columns: " + ", ".join(missing[:10]))
    if df.empty:
        raise ValueError("the CSV has no rows")
    X = df[FEATURES]
    pred = model.predict(X)
    proba = model.predict_proba(X)
    classes = list(model.classes_)
    idx = classes.index("attack") if "attack" in classes else -1
    scores = [float(v) for v in (proba[:, idx] if idx >= 0 else [0.0] * len(df))]
    out = df.copy()
    out["prediction"] = pred
    out["score"] = [round(s, 6) for s in scores]
    out["severity"] = [severity_for(s) for s in scores]
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Score NSL-KDD rows.")
    parser.add_argument("input", help="CSV file with the 41 feature columns")
    parser.add_argument("--out", default=None, help="output CSV (default: <input>_scored.csv)")
    parser.add_argument("--model", default=str(ROOT / "output" / "ids_binary.joblib"))
    args = parser.parse_args()

    model_path = Path(args.model)
    if not model_path.exists():
        print(f"model not found: {model_path}", file=sys.stderr)
        return 1
    try:
        df = pd.read_csv(args.input)
    except Exception as exc:
        print(f"cannot read the CSV: {exc}", file=sys.stderr)
        return 1

    try:
        model = load_model(model_path)
        scored = score(df, model)
    except Exception as exc:
        print(f"scoring failed: {exc}", file=sys.stderr)
        return 1

    out_path = Path(args.out) if args.out else Path(args.input).with_name(Path(args.input).stem + "_scored.csv")
    scored.to_csv(out_path, index=False)
    attacks = int((scored["prediction"] == "attack").sum())
    print(f"scored {len(scored):,} rows -> {out_path}  (attacks: {attacks:,})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
