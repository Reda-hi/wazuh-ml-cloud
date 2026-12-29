<div align="center">

# wazuh-ml-cloud

**Detect simulated cloud-storage exfiltration with Wazuh rules and machine learning**

**ENSAM Casablanca — Département Génie Informatique**<br>
**Filière Cybersécurité et Cloud Computing — 2ème année**<br>
**Année universitaire : 2026–2027**

![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776ab?style=flat-square&logo=python&logoColor=white)
![Wazuh 4.14](https://img.shields.io/badge/Wazuh-4.14-005571?style=flat-square)
![scikit-learn 1.10](https://img.shields.io/badge/scikit--learn-1.10-f7931e?style=flat-square&logo=scikitlearn&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-comparison_app-ff4b4b?style=flat-square&logo=streamlit&logoColor=white)

[Overview](#overview) · [Quick start](#quick-start) · [Dataset](#dataset) · [Wazuh](#wazuh-integration) · [Results](#results) · [Documentation](#documentation)

</div>

This project compares threshold-based Wazuh rules with a random-forest model for detecting suspicious activity in object-storage access logs. It generates synthetic S3-style events, scores each service account in five-minute windows, and supports batch prediction replay into Wazuh for side-by-side analysis.

> [!NOTE]
> All activity and results are simulated. Predictions are computed in batch, not in real time; the reported metrics do not represent production performance.

## Overview

```mermaid
flowchart LR
    E["Synthetic access events"] --> R["Replay to access.log"]
    M["Random-forest scoring"] --> P["ML prediction events"]
    P --> R
    R --> A["Wazuh agent"]
    A --> W["Manager rules and ML alert"]
    W --> I["Indexer and dashboard"]
    I --> X["Alert export"]
    X --> S["Streamlit comparison app"]
```

- **Analysis unit:** one service account per five-minute UTC window (`window_id`).
- **Features:** 13 behavioral features from event time and prior history; labels and attack scenarios are excluded.
- **Evaluation:** chronological train/validation/test split by whole days. The model and alert threshold are frozen before test evaluation.
- **Detection modes:** Wazuh rules, ML alerts, and both together.

## Quick start

Python 3.12 or later is required. Dependencies, including scikit-learn 1.10.0 for the committed model, are pinned in `requirements.txt`.

### Linux and macOS

```bash
git clone https://github.com/Reda-hi/wazuh-ml-cloud.git
cd wazuh-ml-cloud
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Windows PowerShell

The model checksum is calculated from the exact bytes of `models/threshold.json`. Disable Git's automatic line-ending conversion before cloning so the checksum remains valid:

```powershell
git -c core.autocrlf=false clone https://github.com/Reda-hi/wazuh-ml-cloud.git
cd wazuh-ml-cloud
git config core.autocrlf false
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

### Score the included test data

Run from the repository root:

```bash
python src/score.py
```

This verifies the frozen model and threshold, computes features from the event log, and writes one prediction per test window to `results/ml_predictions.json`.

### Run the comparison app

```bash
streamlit run app.py
```

The app loads the included `results/alertes_test.json` by default. You can upload another Wazuh alert export in the sidebar. It compares rules-only, rules-plus-ML, and ML-only results, and lets you inspect windows and their source events.

For a fresh Wazuh run, exporting alerts is a manual step: run the `curl` example in [Architecture and Wazuh setup](docs/architecture.md), then upload the resulting export in the app sidebar.

## Dataset

The deterministic generator creates synthetic object-storage activity from **2026-11-11 through 2026-12-05 UTC**.

| Measure | Value |
|---|---:|
| Events | 104,032 |
| Service accounts / buckets | 8 / 4 |
| Five-minute windows | 27,589 |
| Positive windows | 446 (1.62%) |
| Malicious episodes | 111 |

The chronological split contains 16,563 training windows (257 positive), 5,408 validation windows (89 positive), and 5,618 test windows (100 positive).

The four attack scenarios are mass downloads (`burst` and `low_and_slow`), bucket enumeration (`loud` and `quiet`), off-hours access, and compromised accounts. Benign but noisy activity—such as backups, analytics batches, and billing peaks—is included to make false alerts measurable.

Labels are stored separately in `data/labels.csv`. `data/attack_manifest.csv` is for quality checks and error analysis only; neither file is sent to Wazuh.

Regenerate and validate the dataset from the repository root:

```bash
python src/generate_logs.py --out data
python src/make_sample.py --data data
python src/validate_dataset.py --data data --determinism
python src/dataset_stats.py --data data
```

## Model pipeline

`src/prepare.py` builds one feature row per window. `src/train.py` compares logistic regression and random forest using training and validation data only; it writes candidate artifacts such as `models/model_base.joblib` and `models/threshold_base.json` without replacing the committed frozen model.

`src/prepare.py` reads an existing JSONL event file or CSV event export and extracts model features from it; it does not fetch events from Wazuh. The Wazuh alert export example uses `curl` (see [Architecture and Wazuh setup](docs/architecture.md)). If “extraction” means retrieving events from Wazuh, that step is currently manual rather than a Python script.

The selected random forest uses 200 trees, maximum depth 16, and a minimum of three samples per leaf. Its validation PR-AUC is 0.979. The alert threshold, 0.3395, was selected on validation data to maximize recall while meeting a minimum precision of 0.8.

The test evaluation artifacts are included in `results/`. `src/evaluate.py` protects the one-time test evaluation and requires the frozen model and threshold. Do not use the test results to tune the model or threshold.

## Wazuh integration

The integration has a Wazuh 4.14.11 manager and an Ubuntu agent running Wazuh 4.12.0. Add `wazuh/agent_localfile.xml` to the agent configuration and merge the project rules from `wazuh/local_rules.xml` into the manager's local rules. Import `wazuh/dashboard.ndjson` through the Wazuh dashboard's Saved Objects interface.

For the replay, copy `src/replay.py` as `replay.py`, `data/events.jsonl` as `events.jsonl`, and `results/ml_predictions.json` as `ml_predictions.json` into the same directory on the agent machine. Replay the test split at 30× speed, then append the ML predictions:

```bash
sudo python3 replay.py --in events.jsonl --out /var/log/cloudsim/access.log --split test --speed 30
tr -d '\r' < ml_predictions.json | sudo tee -a /var/log/cloudsim/access.log > /dev/null
```

`src/score.py` writes prediction records to a local JSONL file; it does not connect to Wazuh. The `tee` command above is the manual handoff: it appends those records to the monitored log so the Wazuh agent can collect them. There is no separate Python sender in the current project.

In short, both Wazuh data transfers are manual: alerts are exported with `curl`, and ML predictions are appended to the agent's monitored log with `tee`.

The main reference rules are `100101` (off-hours access), `100102` (unusual source IP), `100110` (high read frequency), and `100111` (repeated denials). Rules `100200` and `100201` receive ML predictions and alert on positive predictions. Frequency rules depend on event arrival time, so replay timing affects their results.

## Results

On the 5,618-window test set, a window is counted once if any alert covers it, regardless of how many alerts it receives.

| Configuration | Detected | Missed | False alerts | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| Wazuh rules | 63 | 37 | 119 | 0.346 | 0.630 |
| Rules + ML | 99 | 1 | 139 | 0.416 | 0.990 |
| ML only | 96 | 4 | 34 | 0.738 | 0.960 |

The model's test PR-AUC is 0.966. It detects all 24 `low_and_slow` positive windows in the test set, while the reference rules detect one. Results are limited to these generated scenarios and the small test set.

## Project layout

```text
app.py       Streamlit comparison app
data/        Synthetic events, labels, manifest, and dataset statistics
docs/        Architecture, dataset, feature, scenario, and result notes
models/      Frozen and candidate models, thresholds, and checksums
results/     Predictions, metrics, and Wazuh alert export
src/         Generation, preparation, training, scoring, validation, and replay
wazuh/       Agent configuration, local rules, and dashboard export
```

## Documentation

- [Architecture and Wazuh setup](docs/architecture.md)
- [Dataset details](docs/dataset.md) and [attack scenarios](docs/scenarios.md)
- [Model features](docs/features.md) and [model selection](docs/decision.md)
- [Detailed results and error analysis](docs/synthese.md)

## Contributors

| Contributor | Contribution |
|---|---|
| Ahmed Rida | Dataset and scenario generation |
| Ghalia | Features and machine-learning model |
| Aya | Wazuh integration, rules, and dashboard |
| Ayoub | Streamlit comparison app |
