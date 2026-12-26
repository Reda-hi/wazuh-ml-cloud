# Model decision (made on validation only)
- Chosen: random forest, base features (13), max_depth=16, min_samples_leaf=3, n_estimators=200
- Why: val PR-AUC 0.979 vs 0.823 for logreg. Account one-hot gave 0.985 (within noise, identical TP/FP/FN),
  so the simpler variant is kept because it generalizes to unseen accounts.
- Threshold: 0.3395 (max recall with precision >= 0.8 on validation).
- Frozen before any evaluation on the test split.
