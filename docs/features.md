# Model features (Ghalia)

Unit of analysis: one service account over a 5-minute window (`window_id` = `account@YYYY-MM-DDTHH:MM`, UTC, computed with `common.window_id`).
All features come from `event_time` (never from the Wazuh ingestion timestamp) and use only information available at the end of the window. Code: `src/prepare.py`.

## The 13 features

| Feature | Definition | Why it exists |
|---|---|---|
| `n_requests` | number of events of the account in the window | Activity intensity: few events normally, dozens in attacks. A Wazuh rule can also count it. |
| `log_bytes` | log(1 + bytes read by `GetObject`) | The only volume feature. It sees `low_and_slow` (20 to 40 GB per window with few requests), which a Wazuh rule cannot see because it does not sum `bytes`. The log compresses the scale (from 0 to tens of GB). |
| `n_objects` | number of distinct objects (non-empty keys) | A mass download or an enumeration touches many different objects. Caution: the analytics batch also reads about 80 per window (a hard benign case). |
| `n_buckets` | number of distinct buckets | Enumeration walks through all 4 buckets; a compromised account touches unusual buckets. |
| `rate_403` | share of denied events (403) | Enumeration (about 40 to 45% denials) and compromised account (about 20%). Benign 403 bursts are a source of false alerts. |
| `offhours_share` | share of events during off-hours (before 06:00 or from 20:00 UTC, definition from `common.py`) | `off_hours_access` scenario. In practice it is 0 or 1, because 5-minute windows do not straddle these boundaries. |
| `n_list` | number of `ListBucket` events | Enumeration (55 to 70% `ListBucket`). `svc-monitor` legitimately does it. |
| `n_ips` | number of distinct source IP addresses | A compromised account often shows two addresses in the same window. |
| `n_rare_ip` | number of events whose IP made up less than 1% of the account's events on previous days (or was unknown) | Account used from an unusual address. It stays active during the whole attack, unlike a simple "IP never seen" flag that fires only on the first window. |
| `n_rare_bucket` | same principle for the bucket | Account touching a bucket it (almost) never uses. |
| `bytes_vs_hist` | `log_bytes` minus log(1 + the account's past average of bytes read per active window) | Compares with the same account's usual behavior: 1 GB is normal for one account and not for another. The current window is excluded from the average; an account's first window gets 0. |
| `hour_sin`, `hour_cos` | time of day encoded on a circle | Let the model learn daily rhythms (a backup at 02:00 is normal). Two features because time is cyclic (23:55 is close to 00:00). |

## Deliberately not used
- The account name: a one-hot variant was tested on validation (PR-AUC 0.985 vs 0.979, same TP/FP/FN). It was dropped because the simpler model generalizes to unseen accounts.
- `label`, `scenario`, `attack_manifest.csv`: never features (error analysis only).
- The Wazuh ingestion timestamp.

## Precautions against leakage
- History (`n_rare_*`, `bytes_vs_hist`) uses only previous days or windows.
- Standardization (logistic regression) is fitted on the training set only (it is inside the pipeline).
- Threshold and hyperparameters were fixed on validation; the test set was evaluated only once (git tags `frozen-before-test` and `evaluated-on-test`).

## Limits
- Cold start: `n_rare_*` is 0 on the first day and while an account has fewer than 200 events of history.
- Computing the history requires processing the file from the beginning: `score.py` reads the whole file, then keeps the requested windows.
- The 1% (rarity) and 200 (minimum history) parameters were fixed in advance, not tuned.
