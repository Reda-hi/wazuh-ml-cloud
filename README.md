<div align="center">

# wazuh-ml-cloud

*Catch data exfiltration from cloud object storage with Wazuh rules and machine learning*

![Python](https://img.shields.io/badge/Python-3.12+-3776ab?style=flat-square&logo=python&logoColor=white)
![Wazuh](https://img.shields.io/badge/Wazuh-4.14-005571?style=flat-square)
![scikit-learn](https://img.shields.io/badge/scikit--learn-Random_Forest-f7931e?style=flat-square&logo=scikitlearn&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-comparison_app-ff4b4b?style=flat-square&logo=streamlit&logoColor=white)

**ENSAM Casablanca** • Cybersecurity and Cloud Computing, 2nd year • 2026-2027

[Context](#context) • [Overview](#overview) • [Getting started](#getting-started) • [Run with Wazuh](#run-with-wazuh) • [Results](#results) • [Resources](#resources)

</div>

Counting rules are good at spotting noisy attacks, but a patient attacker who downloads a few very large files can slip under them. This project simulates S3-style access logs, scores each service account over 5-minute windows with a random forest, and sends the predictions back into Wazuh to compare both approaches.

> [!NOTE]
> All data is simulated. Predictions are computed in batch and re-injected into Wazuh, so this is not real-time detection.

## Context

This is a second-year university project of the Cybersecurity and Cloud Computing track, Computer Engineering department, ENSAM Casablanca (2026-2027). It is a cross-module project that applies three courses to one detection case:

| Module | Where it shows up here |
|---|---|
| Modern Infrastructures (*Infrastructures modernes*) | Two-VM lab on an internal network, Wazuh server and agent |
| Cloud Computing | Object storage access logs, service accounts and buckets |
| Cybersecurity Data Analytics (*Cybersécurité Data Analytics*) | Behavioural features, model comparison, evaluation against Wazuh rules |

The question it answers: on the same test data, what does each configuration detect, and how does adding ML change the number of missed cases and false alerts?

**Monitored service and risk.** We watch a simulated object storage service used by 8 service accounts across 4 buckets (`backups`, `clients-pii`, `logs`, `public-assets`). Legitimate activity includes nightly backups, analytics batches, reports and billing runs. The risk is data exfiltration, for example a compromised account copying customer data or database backups out of storage.

## Overview

```mermaid
flowchart LR
    subgraph SRC["VM cloud-src (10.10.10.20)"]
        GEN["replay.py<br/>events.jsonl"] --> LOG["access.log"]
        PRED["ml_predictions.json"] --> LOG
        LOG --> AG["Wazuh agent"]
    end
    subgraph SIEM["VM wazuh-ml (10.10.10.10)"]
        MAN["Manager<br/>JSON decoder + rules"] --> IDX["Indexer"] --> DASH["Dashboard"]
    end
    AG --> MAN
    ML["score.py"] --> PRED
    IDX --> EXP["Alert export"] --> APP["Streamlit app"]
```

### Features

- **Reproducible dataset**: 104,032 events over 25 days, 8 service accounts and 4 buckets, generated with a fixed seed.
- **Four attack scenarios**: mass download, bucket enumeration, off-hours access and compromised account, hidden among noisy legitimate activity.
- **Leak-aware model**: 13 behavioural features, chronological split, and a model frozen with SHA-256 checksums before testing.
- **Wazuh integration**: custom rules for both the baseline and the ML alerts, plus a ready-to-import dashboard.
- **Side-by-side comparison**: a Streamlit app to explore rules, ML, both together and the effect of the threshold.

## Getting started

You need Git and Python 3.12 or later.

```bash
git clone https://github.com/Reda-hi/wazuh-ml-cloud.git
cd wazuh-ml-cloud
python3 -m venv venv
source venv/bin/activate    # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### Score the test days

The dataset and the trained model are included, so you can score straight away:

```bash
python src/prepare.py    # events -> data/features.csv
python src/score.py      # features + frozen model -> results/ml_predictions.json
```

### Open the comparison app

```bash
git checkout origin/p4-streamlit -- app.py
streamlit run app.py
```

Upload `results/alertes_test.json` in the sidebar to compare the Wazuh rules with the model.

> [!IMPORTANT]
> `app.py` currently lives on the `p4-streamlit` branch, which is why the first command is needed.

### Regenerate the data or retrain

```bash
python src/generate_logs.py --out data
python src/validate_dataset.py --data data --determinism
python src/train.py
```

Training uses only the train and validation days. It writes `model_base.joblib` and `threshold_base.json` in `models/`, leaving the frozen model untouched. It also rewrites the validation files in `results/`.

## Run with Wazuh

The lab uses two VirtualBox VMs: a Wazuh 4.14.11 server and an Ubuntu 26.04 source machine with a 4.12.0 agent.

1. Add the block from `wazuh/agent_localfile.xml` to `/var/ossec/etc/ossec.conf` on the agent.
2. Merge `wazuh/local_rules.xml` into `/var/ossec/etc/rules/local_rules.xml` on the manager.
3. Restart both, then import `wazuh/dashboard.ndjson` from **Dashboards Management > Saved objects**.
4. Copy `events.jsonl`, `replay.py` and `ml_predictions.json` to the source VM and run:

```bash
# Replay the test days at 30x speed (about 4 hours)
sudo python3 replay.py --in events.jsonl --out /var/log/cloudsim/access.log --split test --speed 30

# Inject the ML predictions
tr -d '\r' < ml_predictions.json | sudo tee -a /var/log/cloudsim/access.log > /dev/null
```

> [!WARNING]
> Check that no replay is already running (`pgrep -af replay.py`) before starting one. Frequency rules depend on arrival time.

| Rule ID | Purpose |
|---|---|
| 100100, 100103, 100104 | S3 event, denied request, object read |
| 100101 | Off-hours access (00:00–06:00, three office accounts) |
| 100102 | Source IP outside `10.10.0.0/16` |
| 100110 | 50 reads by one account in 10 seconds of replay |
| 100111 | 15 denials by one account in 10 seconds of replay |
| 100200, 100201 | ML prediction received, ML alert |

## Demonstration

The model adds an alert alongside the reference rules. It does not filter or replace them: rule `100201` fires when `ml_pred` is 1. Two cases from the test set show both outcomes:

| Window | Activity | Score | Result |
|---|---|---:|---|
| `svc-reporting@2026-12-03T19:10` | 35 requests, about 40 GB read (low-and-slow download) | 0.993 | ML alert `100201`, no reference rule fires |
| `svc-analytics@2026-12-01T07:00` | 3 requests, under 2 MB read (normal) | 0.010 | Prediction received (`100200`), no alert |

To trace an alert back, take its `data.window_id` (`account@start time`) and search the raw events in Wazuh for that `data.account`, with `data.event_time` inside the 5-minute window.

> [!TIP]
> Use `data.event_time`, not the Wazuh `timestamp`, which records when the event was ingested.

## Results

Test set: 5 days, 5,618 windows, 100 of them malicious. Both configurations are counted the same way: a window is flagged if at least one alert covers it, however many alerts it receives.

| | Wazuh rules | ML | Rules + ML |
|---|---:|---:|---:|
| Detected | 63 | 96 | **99** |
| Missed | 37 | 4 | **1** |
| False alerts | 119 | **34** | 139 |
| Precision | 0.346 | **0.738** | 0.416 |
| Recall | 0.630 | 0.960 | **0.990** |

The biggest gap is on low-and-slow downloads: the rules catch 1 of 24 windows, the model catches all 24. Rules still do slightly better on compromised accounts (23 of 23 against 21) and off-hours access (18 of 18 against 17).

The model reaches a test PR-AUC of 0.966, with a threshold of 0.3395 chosen on validation data only.

> [!CAUTION]
> These figures do not measure real-world performance. Attacks follow simple generation rules, the test set has only 100 malicious windows, and 22 of the 34 ML false alerts come from a single month-end billing peak.

## Project structure

```
data/      events, labels and dataset statistics
docs/      design notes
models/    frozen model, threshold and checksums
results/   predictions, metrics and Wazuh alert export
src/       data generation, features, training, scoring and replay
wazuh/     rules, agent configuration and dashboard
```

## Resources

Project documentation, mostly in French:

- [Architecture and alert export](docs/architecture.md)
- [Dataset](docs/dataset.md) and [attack scenarios](docs/scenarios.md)
- [Features](docs/features.md) and [model decision](docs/decision.md)
- [Model results and error analysis](docs/synthese_P3.md)
- [Wazuh documentation](https://documentation.wazuh.com/)

## Team

Built by Aya (Wazuh integration), Reda-hi (dataset), Ghalia-Elko (features and model) and Ayoub (comparison app).
