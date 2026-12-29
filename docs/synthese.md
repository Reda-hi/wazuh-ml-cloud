# Ghalia's synthesis: features, models, threshold and results

## Case and data
The monitored service is a simulated object store used by 8 service accounts across 4 buckets (`backups`, `clients-pii`, `logs`, `public-assets`). The risk studied is exfiltration: for example, a compromised account copying customer data or backups.

Data exfiltration detected through unusual read volume in simulated object-storage access logs. Unit of analysis: one service account over 5 minutes. 27,589 windows, 446 positive (1.62%). Chronological split by whole days: training 15 days (257 positives), validation 5 days (89), test 5 days (100).

## Features
13 features (details in `docs/features.md`): volume and rhythm (`n_requests`, `log_bytes`, `n_objects`, `n_buckets`, `n_list`, `n_ips`), denials (`rate_403`), time of day (`offhours_share`, `hour_sin`, `hour_cos`) and deviation from the account's usual behavior, computed from history only (`n_rare_ip`, `n_rare_bucket`, `bytes_vs_hist`). No label or scenario name enters the features.

## Models and hyperparameters
Two models trained on the same training data and compared on the same validation set (criterion: PR-AUC, suited to rare positives), seed 42.

| Model | Grid | Best configuration | Validation PR-AUC |
|---|---|---|---|
| Logistic regression (standardization, `class_weight=balanced`) | C in {0.01, 0.1, 1, 10, 100} | C = 10 | 0.823 |
| Random forest (`class_weight=balanced_subsample`) | `n_estimators` {200, 400} x `max_depth` {None, 8, 16} x `min_samples_leaf` {1, 3, 5} | 200 trees, depth 16, minimum 3 samples per leaf | 0.979 |

The random forest is selected. A variant adding the account (one-hot) gives 0.985 for the forest, with the same TP/FP/FN on validation: it is dropped in favor of the simpler model.

## Threshold
Threshold 0.3395: maximum recall with a precision of at least 0.8 on validation (TP 87, FP 21, FN 2, precision 0.806, recall 0.978). The model and threshold were frozen (SHA-256 checksums, git tag `frozen-before-test`) before any evaluation on the test set.

## Test results (single evaluation)
PR-AUC 0.966. TP 96, FP 34, FN 4, TN 5,484. Precision 0.738, recall 0.960, F1 0.835.

| Scenario | Detected / positive |
|---|---|
| mass_download | 38 / 38 (burst 14/14, low_and_slow 24/24) |
| bucket_enumeration | 20 / 21 (loud 9/9, quiet 11/12) |
| off_hours_access | 17 / 18 |
| compromised_account | 21 / 23 |

Errors: 22 of the 34 false alerts fall on 1 December, the day of the month-end billing peak, and 18 involve `svc-billing`. This is consistent with a rare benign behavior never seen in training (only its reduced Monday version appears there). Of the 4 missed cases, 3 are windows with 1 to 2 requests (probably a single malicious event among normal activity, indistinguishable at this scale) and 1 is an off-hours window with 6 requests (score 0.033).

## Comparison with the reference Wazuh rules
Both configurations are evaluated on the same 5,618 test windows, with the same labels. A window counts once, even if it receives several alerts. The "rules + ML" configuration flags a window as soon as a reference rule (100101, 100102, 100110, 100111) or the ML rule (100201) fires.

| Configuration | Detected (out of 100) | Missed | False alerts | Precision | Recall |
|---|---|---|---|---|---|
| Rules only | 63 | 37 | 119 | 0.346 | 0.630 |
| Rules + ML | 99 | 1 | 139 | 0.416 | 0.990 |
| ML only | 96 | 4 | 34 | 0.738 | 0.960 |

| Scenario | Rules only | Rules + ML | ML only |
|---|---|---|---|
| Mass download | 13 / 38 | 38 / 38 | 38 / 38 |
| Bucket enumeration | 9 / 21 | 20 / 21 | 20 / 21 |
| Off-hours access | 18 / 18 | 18 / 18 | 17 / 18 |
| Compromised account | 23 / 23 | 23 / 23 | 21 / 23 |

**What the ML adds.** Adding the ML detects 36 more suspicious windows, at the cost of 20 additional false alerts. The clearest gap concerns slow downloads (`low_and_slow`): the rules see 1 out of 24, the ML 24 out of 24.

**A case where the decisions differ.** In window `svc-reporting@2026-12-03T19:10`, the account makes 35 requests and reads about 40 GB of backups. No rule fires, because 100110 waits for 50 reads. The model, which takes the byte volume into account, gives a score of 0.993.

**What the rules still contribute.** Three suspicious windows are seen by the rules but not by the ML: an off-hours access (score 0.033) and two compromised-account cases flagged by the unknown address (scores 0.003 and 0.232). Only one window escapes both: an enumeration by `svc-analytics` on 05/12 at 20:40.

**False alerts.** The rules produce 119, against 34 for the ML, 14 of them in common. The mass-download rule (100110) is involved in 56 of these windows. Keeping both reduces missed cases, but does not reduce the analysis workload: the ML adds alerts and does not filter those of the rules.

## Limits
- An event that triggers 100101 or 100102 does not enter the counters of 100110 and 100111, which can reduce the detections of the frequency rules.
- Simulated data generated from simple laws: conclusions are limited to the generated scenarios.
- Only 100 test positives: a difference of a few windows can be due to chance.
- Precision drops from 0.806 (validation) to 0.738 (test): hyperparameters and threshold were chosen on validation, so its figures are slightly optimistic, and the month-end peak exists only in validation and test.
- The threshold is fragile: on validation, precision (0.806) barely exceeds the target (0.8). The threshold-effect curve in Streamlit shows this trade-off.
- History features require previous days (cold start, minimum 200 events per account).
- The initial feature exploration (medians per scenario) covered the whole dataset, test included. It was descriptive and was not used to choose a model or tune the threshold, but it should be disclosed.
