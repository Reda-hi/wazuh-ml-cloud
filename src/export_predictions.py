"""Export test scores for the Streamlit comparison app (Ayoub): window_id, ml_score, threshold.
Reads results/test_predictions.csv (already produced by evaluate.py): nothing is re-evaluated."""
import json
import pandas as pd

thr = json.load(open("models/threshold.json"))["threshold"]
t = pd.read_csv("results/test_predictions.csv")
out = pd.DataFrame({"window_id": t["window_id"], "ml_score": t["score"], "threshold": thr})

labels = pd.read_csv("data/labels.csv")
assert out["window_id"].is_unique
assert set(out["window_id"]) <= set(labels["window_id"]), "window_id missing from labels.csv"
assert ((out["ml_score"] >= out["threshold"]).astype(int) == t["pred"]).all(), "decisions differ from evaluate.py"

out.to_csv("results/predictions.csv", index=False)
print(f"{len(out)} rows -> results/predictions.csv, alerts at the threshold: {int((out.ml_score >= thr).sum())}")
