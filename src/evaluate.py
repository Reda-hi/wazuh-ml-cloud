"""evaluate.py - final evaluation on the TEST split. RUN ONCE.

Usage (from the repo root):
    python src/evaluate.py

Loads the frozen model + threshold (checksums verified), scores the test windows,
and writes results/test_metrics.json and results/test_predictions.csv.
Nothing is tuned here.
"""
import argparse
import hashlib
import json
import sys
import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

warnings.filterwarnings("ignore", category=FutureWarning, module="sklearn")


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def verify_frozen(frozen_file="models/FROZEN.sha256"):
    for line in Path(frozen_file).read_text().splitlines():
        if not line.strip():
            continue
        expected, path = line.split(None, 1)
        path = path.strip()
        if sha256(path) != expected:
            sys.exit(f"STOP: {path} differs from the frozen version. Evaluation cancelled.")
    print("Checksums OK: model and threshold are the frozen ones.")


def add_variant(te, manifest_path):
    """Attach the attack variant (burst / low_and_slow / loud / quiet) to positive windows.
    Uses attack_manifest.csv for ERROR ANALYSIS ONLY (never a feature)."""
    if not Path(manifest_path).exists():
        return te
    m = pd.read_csv(manifest_path)
    cols = {c.lower(): c for c in m.columns}
    acc, var = cols.get("account"), (cols.get("variant") or cols.get("style"))
    st = next((c for low, c in cols.items() if "start" in low), None)
    en = next((c for low, c in cols.items() if "end" in low), None)
    if not all([acc, var, st, en]):
        print(f"[variant analysis skipped] manifest columns are: {list(m.columns)}")
        return te
    m[st] = pd.to_datetime(m[st], utc=True)
    m[en] = pd.to_datetime(m[en], utc=True)
    te = te.copy()
    te["variant"] = ""
    ws = pd.to_datetime(te["window_start"], utc=True)
    for _, r in m.iterrows():
        mask = ((te["account"] == r[acc]) & (te["label"] == 1) & (te["variant"] == "")
                & (ws < r[en]) & (ws + pd.Timedelta(minutes=5) > r[st]))
        if "scenario" in cols:
            mask &= te["scenario"] == r[cols["scenario"]]
        te.loc[mask, "variant"] = str(r[var])
    return te


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", default="data/features.csv")
    ap.add_argument("--force", action="store_true", help="re-run even if results already exist")
    a = ap.parse_args()

    if Path("results/test_metrics.json").exists() and not a.force:
        sys.exit("results/test_metrics.json already exists: the test set is evaluated ONCE. "
                 "Use --force only for a purely technical re-run (same model, same threshold).")

    verify_frozen()
    meta = json.load(open("models/threshold.json"))
    feats, thr = meta["features"], meta["threshold"]
    model = joblib.load("models/model.joblib")

    df = pd.read_csv(a.features)
    te = df[df["split"] == "test"].copy().reset_index(drop=True)
    y = te["label"].to_numpy()
    print(f"Test windows: {len(te)}  positives: {int(y.sum())}  threshold: {thr:.4f}  model: {meta['model_name']}")

    te["score"] = model.predict_proba(te[feats])[:, 1]
    te["pred"] = (te["score"] >= thr).astype(int)

    tp = int(((te.pred == 1) & (te.label == 1)).sum())
    fp = int(((te.pred == 1) & (te.label == 0)).sum())
    fn = int(((te.pred == 0) & (te.label == 1)).sum())
    tn = int(((te.pred == 0) & (te.label == 0)).sum())
    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)
    f1 = 2 * precision * recall / max(precision + recall, 1e-12)
    metrics = {
        "model": meta["model_name"], "threshold": thr, "n_windows": len(te), "n_positive": int(y.sum()),
        "pr_auc": float(average_precision_score(y, te["score"])),
        "roc_auc": float(roc_auc_score(y, te["score"])),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "validation_reference": {"precision": meta["val_precision"], "recall": meta["val_recall"],
                                 "tp": meta["val_tp"], "fp": meta["val_fp"], "fn": meta["val_fn"]},
    }

    print("\n=== TEST RESULTS (frozen model, frozen threshold) ===")
    print(f"PR-AUC={metrics['pr_auc']:.4f}  ROC-AUC={metrics['roc_auc']:.4f}")
    print(f"TP={tp}  FP={fp}  FN={fn}  TN={tn}")
    print(f"precision={precision:.3f}  recall={recall:.3f}  F1={f1:.3f}")
    print(f"(validation was: precision={meta['val_precision']:.3f}  recall={meta['val_recall']:.3f})")

    pos = te[te.label == 1]
    by_scen = pos.groupby("scenario")["pred"].agg(windows="size", detected="sum", recall="mean").round(3)
    print("\nRecall per scenario:")
    print(by_scen)
    metrics["recall_per_scenario"] = json.loads(by_scen.to_json(orient="index"))

    te = add_variant(te, "data/attack_manifest.csv")
    if "variant" in te:
        pv = te[te.label == 1].copy()
        pv["variant"] = pv["variant"].replace("", "unmatched")
        by_var = pv.groupby(["scenario", "variant"])["pred"].agg(windows="size", detected="sum", recall="mean").round(3)
        print("\nRecall per scenario and variant:")
        print(by_var)
        metrics["recall_per_variant"] = {f"{s}/{v}": row for (s, v), row in
                                         json.loads(by_var.to_json(orient="index")).items()} \
            if False else {f"{s}/{v}": {k: float(x) for k, x in r.items()} for (s, v), r in by_var.iterrows()}

    fps = te[(te.label == 0) & (te.pred == 1)].copy()
    fps["day"] = pd.to_datetime(fps["window_start"], utc=True).dt.strftime("%Y-%m-%d")
    print(f"\nFalse positives: {len(fps)}")
    if len(fps):
        print("by account:\n" + fps.groupby("account").size().to_string())
        print("by day:\n" + fps.groupby("day").size().to_string())
        print("5 highest-scoring false positives:")
        print(fps.nlargest(5, "score")[["window_id", "score", "n_requests", "log_bytes"]].round(3).to_string(index=False))

    fns = te[(te.label == 1) & (te.pred == 0)]
    print(f"\nFalse negatives: {len(fns)}")
    if len(fns):
        print(fns[["window_id", "scenario", "score", "n_requests", "log_bytes"]].round(3).to_string(index=False))

    Path("results").mkdir(exist_ok=True)
    cols = ["window_id", "account", "window_start", "label", "scenario", "score", "pred"]
    te[cols].to_csv("results/test_predictions.csv", index=False)
    with open("results/test_metrics.json", "w") as f:
        json.dump(metrics, f, indent=2)
    print("\nSaved results/test_predictions.csv and results/test_metrics.json")


if __name__ == "__main__":
    main()
