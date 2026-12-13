"""Turn the raw NSL-KDD text files into ready-to-use CSVs with headers.

The Predict tab needs a CSV with the 41 feature column names.
The raw KDDTest+.txt and KDDTrain+.txt files have no header row, so we build
new files in data/samples/ and leave data/raw/ untouched.

Usage:
    python src/make_csv_samples.py
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw" / "nsl_kdd"
OUT = ROOT / "data" / "samples"

# 41 NSL-KDD features, in file order, plus the two label columns.
COLUMNS = [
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
    "label", "difficulty",
]


def load(name: str) -> pd.DataFrame:
    path = RAW / name
    df = pd.read_csv(path, header=None, names=COLUMNS)
    df["label"] = df["label"].astype(str).str.strip().str.rstrip(".")
    return df


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)

    train = load("KDDTrain+.txt")
    test = load("KDDTest+.txt")

    # Small mixed sample: first 10 normal rows and first 10 attack rows of the test set.
    normal = test[test["label"] == "normal"].head(10)
    attacks = test[test["label"] != "normal"].head(10)
    mixed = pd.concat([normal, attacks]).reset_index(drop=True)

    targets = {
        "KDDTest_200.csv": test.head(200),
        "KDDTest_mixed_20.csv": mixed,
        "KDDTrain_200.csv": train.head(200),
    }
    for filename, df in targets.items():
        path = OUT / filename
        df.to_csv(path, index=False)
        print(f"wrote {path}  ({len(df)} rows)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
