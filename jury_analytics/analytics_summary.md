# Dataset-creation analytics

> All events are synthetic. The raw JSONL logs contain no attack labels.

## Dataset structure

- Period: 2026-11-11 to 2026-12-05 UTC
- Event records: 104,032
- Unique service accounts: 8
- Unique buckets: 4
- Labeled account-windows: 27,589 (five-minute windows)
- JSONL event fields: 9
- Attack episodes in manifest: 111

Each line of `events.jsonl` is a JSON access record. The separate `labels.csv` labels an account's five-minute window; it does not label each event individually.

## Attack percentages

| Measure | Count | Share |
|---|---:|---:|
| Attack-generated event records | 17,697 | 17.01% of all event records |
| Baseline event records | 86,335 | 82.99% of all event records |
| Positive windows | 446 | 1.62% of all labeled windows |
| Normal windows | 27,143 | 98.38% of all labeled windows |

Attack-event counts come from summing `n_events` in `attack_manifest.csv`; positive-window counts come from `labels.csv`. These percentages use different denominators.

## Attack mix

| Scenario | Episodes (% of episodes) | Event records (% of attack records) | Positive windows (% of positive windows) |
|---|---:|---:|---:|
| Mass download | 38 (34.2%) | 7,065 (39.9%) | 163 (36.5%) |
| Bucket enumeration | 28 (25.2%) | 4,273 (24.1%) | 91 (20.4%) |
| Off-hours access | 21 (18.9%) | 3,335 (18.8%) | 89 (20.0%) |
| Compromised account | 24 (21.6%) | 3,024 (17.1%) | 103 (23.1%) |

## Log fields

| Field | Type | Meaning |
|---|---|---|
| `log_source` | string | Log producer identifier |
| `event_time` | UTC timestamp | Time of the access event |
| `account` | string | Service account making the request |
| `action` | string | Object-storage operation |
| `bucket` | string | Target bucket |
| `object_key` | string | Object path; empty for ListBucket |
| `bytes` | integer | Bytes associated with the request |
| `status_code` | integer | Simulated response code |
| `src_ip` | IPv4 string | Source address |

## Generated figures

- `01_dataset_overview.png`: size, scope, and date range.
- `02_log_structure.png`: a real JSONL example and the nine event fields.
- `03_attack_proportions.png`: attack event-record share and positive-window share.
- `04_attack_scenario_mix.png`: scenario percentages by episodes, event rows, and labeled windows.
- `05_log_field_distributions.png`: actions, buckets, accounts, and status codes.
- `06_daily_generation.png`: event volume and episode starts over time.
