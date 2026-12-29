# Architecture et intégration Wazuh (Aya)

```mermaid
flowchart LR
    subgraph PC["PC Windows + VirtualBox"]
        subgraph SRC["VM cloud-src 10.10.10.20"]
            GEN["replay.py<br/>events.jsonl"] --> LOG["/var/log/cloudsim/access.log"]
            PRED["ml_predictions.json"] --> LOG
            LOG --> AG["Agent Wazuh"]
        end
        subgraph SIEM["VM wazuh-ml 10.10.10.10"]
            MAN["Manager<br/>décodeur JSON + règles"] --> FB["Filebeat"] --> IDX["Indexer"] --> DASH["Dashboard"]
        end
        ML["Modèle (score.py)"] --> PRED
        IDX --> EXP["Export des alertes"] --> APP["Streamlit"]
    end
    AG -- "réseau interne labnet" --> MAN
```

## Composants
| Élément | Détail |
|---|---|
| `wazuh-ml` | Wazuh 4.14.11 (manager, indexer, dashboard). Dashboard : https://localhost:8443, SSH : port 2222 |
| `cloud-src` | Ubuntu 26.04, agent Wazuh 4.12.0, SSH : port 2223 |
| Réseau | Adaptateur 1 NAT, adaptateur 2 réseau interne `labnet` |
| Collecte | `wazuh/agent_localfile.xml` |
| Règles | `wazuh/local_rules.xml` |
| Tableau de bord | `wazuh/dashboard.ndjson` (à importer via Dashboards Management, Saved objects) |

## Règles
| ID | Rôle |
|---|---|
| 100100, 100103, 100104 | Événement S3, refus 403, lecture |
| 100101 | Référence : accès hors horaires (svc-billing, svc-analytics, svc-reporting, 00h-06h) |
| 100102 | Référence : adresse hors 10.10.0.0/16 |
| 100110 | Référence : 50 lectures par compte en 10 s (5 min rejouées x30) |
| 100111 | Référence : 15 refus par compte en 10 s |
| 100200, 100201 | Prédiction reçue ; alerte si `ml_pred = 1` |

## Reproduire la démonstration
Sur `cloud-src`, copiez `src/replay.py` sous le nom `replay.py`, `data/events.jsonl` sous le nom `events.jsonl` et `results/ml_predictions.json` sous le nom `ml_predictions.json` dans le même dossier.
Vérifier d'abord qu'aucun rejeu ne tourne (`pgrep -af replay.py`).

```bash
# Rejeu du test (environ 4 h)
sudo python3 replay.py --in events.jsonl --out /var/log/cloudsim/access.log --split test --speed 30
# Réinjection des prédictions
tr -d '\r' < ml_predictions.json | sudo tee -a /var/log/cloudsim/access.log > /dev/null
```

Export des alertes, sur `wazuh-ml` (adapter les dates au rejeu) :

```bash
curl -k -u admin -o alertes_test.json -H 'Content-Type: application/json' 'https://127.0.0.1:9200/wazuh-alerts-*/_search?size=10000' -d '{"track_total_hits":true,"_source":["rule.id","timestamp","data.account","data.event_time","data.window_id","data.ml_score","data.ml_pred"],"query":{"bool":{"filter":[{"terms":{"rule.id":["100101","100102","100110","100111","100201"]}},{"range":{"timestamp":{"gte":"2026-12-27T21:06:00Z"}}}]}}}'
```

## Limites
- Les prédictions sont calculées par lot puis réinjectées : pas de détection en temps réel.
- Les règles de fréquence dépendent de l'heure d'arrivée, d'où le rejeu accéléré.
- Un événement qui déclenche 100101 ou 100102 n'entre pas dans les compteurs 100110 et 100111.
- Les alertes 100201 de l'évaluation ont été envoyées le 27/12, avant le dernier rejeu.
