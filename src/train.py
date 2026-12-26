"""train.py - two models, hyperparameter search, model choice and threshold, on TRAIN/VALIDATION only.

Usage (from the repo root):
    python src/train.py                       # baseline features
    python src/train.py --with-account        # baseline + one-hot account

The TEST split is dropped at load time: this script cannot use it.
Selection criterion: validation PR-AUC. Threshold: maximum recall with precision >= 0.8 on validation.
"""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, precision_recall_curve
from sklearn.model_selection import ParameterGrid
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from common import SEED
from prepare import FEATURES

import warnings
warnings.filterwarnings("ignore", category=FutureWarning, module="sklearn")

MIN_PRECISION = 0.8


def make_lr():
    return Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(class_weight="balanced", max_iter=2000, random_state=SEED)),
    ])


def make_rf():
    return RandomForestClassifier(class_weight="balanced_subsample", random_state=SEED, n_jobs=-1)


GRIDS = {
    "logreg": (make_lr, {"clf__C": [0.01, 0.1, 1, 10, 100]}),
    "random_forest": (make_rf, {
        "n_estimators": [200, 400],
        "max_depth": [None, 8, 16],
        "min_samples_leaf": [1, 3, 5],
    }),
}


def choose_threshold(y, scores, min_precision=MIN_PRECISION):
    """Max recall subject to precision >= min_precision (validation). Fallback: best F1 (documented)."""
    p, r, t = precision_recall_curve(y, scores)
    p, r = p[:-1], r[:-1]                      # align with thresholds
    ok = np.where(p >= min_precision)[0]
    if len(ok):
        i = ok[np.argmax(r[ok])]
        return float(t[i]), "max_recall_at_precision>=%.2f" % min_precision
    f1 = 2 * p * r / (p + r + 1e-12)
    return float(t[np.argmax(f1)]), "fallback_best_f1 (precision target not reachable)"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", default="data/features.csv")
    ap.add_argument("--with-account", action="store_true", help="add one-hot account columns")
    ap.add_argument("--tag", default=None, help="suffix for output files (default: base / account)")
    a = ap.parse_args()
    tag = a.tag or ("account" if a.with_account else "base")

    df = pd.read_csv(a.features)
    df = df[df["split"].isin(["train", "val"])].copy()          # TEST IS NEVER LOADED
    feats = list(FEATURES)
    accounts = []
    if a.with_account:
        accounts = sorted(df.loc[df["split"] == "train", "account"].unique())
        for acc in accounts:
            df["acc_" + acc] = (df["account"] == acc).astype(int)
        feats += ["acc_" + acc for acc in accounts]

    tr, va = df[df["split"] == "train"], df[df["split"] == "val"]
    Xtr, ytr, Xva, yva = tr[feats], tr["label"], va[feats], va["label"]
    print(f"[{tag}] train={len(tr)} (pos {ytr.sum()})  val={len(va)} (pos {yva.sum()})  features={len(feats)}")

    # ---- hyperparameter search: fit on train, score on validation (PR-AUC)
    rows = []
    for name, (factory, grid) in GRIDS.items():
        for params in ParameterGrid(grid):
            m = factory().set_params(**params).fit(Xtr, ytr)
            ap_val = average_precision_score(yva, m.predict_proba(Xva)[:, 1])
            rows.append({"model": name, "params": json.dumps(params), "val_pr_auc": ap_val})
            print(f"  {name:14s} {params}  val PR-AUC = {ap_val:.4f}")
    res = pd.DataFrame(rows).sort_values("val_pr_auc", ascending=False)
    Path("results").mkdir(exist_ok=True)
    res.to_csv(f"results/val_results_{tag}.csv", index=False)

    # ---- best per family (the two-model comparison table) and overall winner
    best_per_model = res.groupby("model").head(1).reset_index(drop=True)
    print("\nBest configuration per model (validation):")
    print(best_per_model.to_string(index=False))
    best = res.iloc[0]
    name, params = best["model"], json.loads(best["params"])

    # ---- refit the winner on TRAIN only, so the validation threshold stays valid
    model = GRIDS[name][0]().set_params(**params).fit(Xtr, ytr)
    sva = model.predict_proba(Xva)[:, 1]
    thr, rule = choose_threshold(yva, sva)
    pred = (sva >= thr).astype(int)
    tp = int(((pred == 1) & (yva == 1)).sum())
    fp = int(((pred == 1) & (yva == 0)).sum())
    fn = int(((pred == 0) & (yva == 1)).sum())
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    print(f"\nWinner: {name} {params}  val PR-AUC={best['val_pr_auc']:.4f}")
    print(f"Threshold={thr:.4f} ({rule}) -> TP={tp} FP={fp} FN={fn}  precision={prec:.3f} recall={rec:.3f}")

    # ---- validation diagnostics (recall per scenario, false positives)
    out = va[["window_id", "account", "window_start", "label", "scenario"]].copy()
    out["score"], out["pred"] = sva, pred
    out.to_csv(f"results/val_predictions_{tag}.csv", index=False)
    pos = out[out["label"] == 1]
    print("\nValidation recall per scenario:")
    print(pos.groupby("scenario")["pred"].agg(windows="size", detected="sum", recall="mean").round(2))
    fps = out[(out["label"] == 0) & (out["pred"] == 1)]
    print(f"\nValidation false positives: {len(fps)}")
    print(fps.groupby("account").size().to_string() if len(fps) else "none")

    # ---- freeze
    Path("models").mkdir(exist_ok=True)
    joblib.dump(model, f"models/model_{tag}.joblib")
    meta = {
        "model_name": f"{name}_v1", "family": name, "params": params, "tag": tag,
        "threshold": thr, "threshold_rule": rule, "features": feats, "accounts": accounts,
        "val_pr_auc": float(best["val_pr_auc"]),
        "val_precision": prec, "val_recall": rec, "val_tp": tp, "val_fp": fp, "val_fn": fn,
        "seed": SEED,
    }
    with open(f"models/threshold_{tag}.json", "w") as f:
        json.dump(meta, f, indent=2)
    print(f"\nSaved models/model_{tag}.joblib and models/threshold_{tag}.json")


if __name__ == "__main__":
    main()
