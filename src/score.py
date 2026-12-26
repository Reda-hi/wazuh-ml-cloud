"""score.py - frozen model -> ml_predictions.json (contract format, one JSON line per window).

Usage (from the repo root):
    python src/score.py                         # test days only (default)
    python src/score.py --split all             # every window of the file
    python src/score.py --events other.jsonl --split all --out results/other_predictions.json

The full event file is always processed, because history features need previous days.
No label or scenario is ever written.
"""
import argparse
import json
import warnings
from pathlib import Path

import joblib
import pandas as pd

from evaluate import verify_frozen
from prepare import build_features, load_events

warnings.filterwarnings("ignore", category=DeprecationWarning)
WINDOW = pd.Timedelta("5min")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", default="data/events.jsonl")
    ap.add_argument("--split", default="test", choices=["train", "val", "test", "all"])
    ap.add_argument("--out", default="results/ml_predictions.json")
    a = ap.parse_args()

    verify_frozen()
    meta = json.load(open("models/threshold.json"))
    thr = meta["threshold"]
    model = joblib.load("models/model.joblib")

    feats = build_features(load_events(a.events))
    if a.split != "all":
        feats = feats[feats["split"] == a.split]
    feats = feats.sort_values(["window_start", "account"]).reset_index(drop=True)

    scores = model.predict_proba(feats[meta["features"]])[:, 1]

    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w") as f:
        for row, s in zip(feats.itertuples(), scores):
            rec = {
                "log_source": "cloudsim-ml",
                "timestamp": (row.window_start + WINDOW).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "window_id": row.window_id,
                "account": row.account,
                "ml_score": round(float(s), 4),
                "ml_pred": int(s >= thr),
                "model": meta["model_name"],
                "threshold": round(thr, 4),
            }
            f.write(json.dumps(rec) + "\n")
    print(f"{len(feats)} windows written to {a.out} ({int((scores >= thr).sum())} alerts, split={a.split})")


if __name__ == "__main__":
    main()
