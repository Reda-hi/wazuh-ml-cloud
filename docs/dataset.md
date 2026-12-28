# Documentation du jeu de données (Ahmed Rida)

## Provenance
Jeu **entièrement simulé** par `src/generate_logs.py` (bibliothèque standard Python uniquement). Aucune donnée réelle.
Graine fixe **42** (flux aléatoires `random.Random("42:baseline")`, `"42:noisy"`, `"42:attacks"` : modifier les scénarios ne change pas
le bruit de fond). Deux exécutions donnent des fichiers identiques octet par octet (vérifié par `validate_dataset.py --determinism`).

## Période et volume
- **25 jours** entiers, UTC : du mercredi **2026-11-11** au samedi **2026-12-05**.
- **104 032 événements**, 8 comptes, 4 buckets, **27 589 fenêtres** de 5 minutes contenant au moins un événement.
- **446 fenêtres positives (1,62 %)**, 111 épisodes malveillants.
- Découpage chronologique 60/20/20 par jours entiers (à utiliser tel quel par Ghalia), défini dans `src/common.py` (`SPLIT_DAYS`, `split_of`) :

| Découpage | Jours | Dates | Fenêtres | Positives | Taux |
|---|---|---|---|---|---|
| Entraînement | 15 | 2026-11-11 → 11-25 | 16 563 | 257 | 1,55 % |
| Validation | 5 | 2026-11-26 → 11-30 | 5 408 | 89 | 1,65 % |
| Test | 5 | 2026-12-01 → 12-05 | 5 618 | 100 | 1,78 % |

Écart avec le cahier des charges : il prévoyait 14 jours et environ 60 000 événements. Le jeu est plus long (25 jours) pour avoir assez de
fenêtres positives dans chaque découpage (≈ 100 en validation et en test) et un test qui contient un vendredi, un samedi et un début de mois.

## Fichiers
| Fichier | Contenu |
|---|---|
| `data/events.jsonl` | logs d'accès, un JSON par ligne, triés par `event_time` (≈ 23 Mo) |
| `data/labels.csv` | une ligne par fenêtre contenant au moins un événement. **Jamais envoyé à Wazuh** |
| `data/events_sample.jsonl`, `data/labels_sample.csv` | échantillon d'une journée d'**entraînement** (2026-11-25, 4 407 événements, 1 172 fenêtres, 22 positives, les 4 scénarios) |
| `data/attack_manifest.csv` | contrôle qualité : épisodes d'attaque, variante, compte, début et fin. **Ne pas utiliser comme variable ni l'envoyer à Wazuh** ; utile pour l'analyse des erreurs |
| `data/dataset_stats.md` | statistiques de contrôle (par compte, par jour, par découpage, par scénario, taux de positifs) |

## Champs (contrat d'interface)
`log_source` (`cloudsim-s3`), `event_time` (UTC, `AAAA-MM-JJTHH:MM:SSZ`), `account`, `action` (`GetObject`, `ListBucket`, `PutObject`, `DeleteObject`),
`bucket` (`backups`, `clients-pii`, `logs`, `public-assets`), `object_key`, `bytes`, `status_code` (200, 403, 404), `src_ip`.

Conventions à connaître :
- **Noms de comptes avec tiret** : `svc-web`, `svc-backup`, `svc-analytics`, `svc-etl`, `svc-logging`, `svc-billing`, `svc-reporting`, `svc-monitor`.
  (Le contrat montrait `svcbackup` dans l'exemple de log et `svc-backup` dans `window_id` : on retient `svc-backup` partout.)
- `ListBucket` : `object_key` vaut `""` (chaîne vide) ; `bytes` est la taille de la liste (400 à 6 000 octets).
- `DeleteObject` et toute requête refusée (403) ou introuvable (404) : `bytes = 0`.
- `window_id` = `compte@AAAA-MM-JJTHH:MM`, minutes arrondies à 5 vers le bas, calculé avec `common.window_id()` (une seule fonction pour tout le monde).
- Heures hors horaires : `[20h, 24h[` et `[0h, 6h[` UTC (`common.is_off_hours`).
- 8 comptes : ip fixe `10.10.10.x` (ex. `svc-backup` = `10.10.10.30`).

## Méthode d'étiquetage
Le générateur marque chaque événement malveillant en mémoire (jamais écrit dans les logs). Une fenêtre vaut `label = 1` si elle contient au moins un
événement malveillant, `0` sinon. `scenario` est `normal` ou le scénario dominant de la fenêtre. Les étiquettes sont calculées avec la même
fonction `window_id` que celle imposée aux autres, puis `validate_dataset.py` vérifie que `labels.csv` couvre exactement les fenêtres des logs.

## Cas bénins bruyants et scénarios malveillants
Voir `docs/scenarios.md` (7 profils bénins bruyants, 4 scénarios dont 2 variantes pour `mass_download` et `bucket_enumeration`).

## Reproduction
```bash
pip install "pandas<3" tabulate          # pandas et tabulate seulement pour dataset_stats.py
python src/generate_logs.py --out data   # logs + labels + manifeste
python src/make_sample.py --data data    # échantillon d'une journée d'entraînement
python src/validate_dataset.py --data data --determinism
python src/dataset_stats.py --data data
```
Empreintes SHA-256 de référence (Python 3.12.3) :
`events.jsonl` = `4c1763f5eeefb72d605b228531b67621799febc021faf9bab8fe3b1e2803ebe7`,
`labels.csv` = `ff27c92f9467db4c0815875dced4b283b35d91fd2732bb00c5b0b1700db4c090`.
Le fichier du dépôt fait référence ; si une autre version de Python produit une empreinte différente, c'est le dépôt qui prime.

## Limites
- Données simulées : les conclusions se limitent aux scénarios générés (lois simples, un seul compte « attaquant » par épisode).
- 446 fenêtres positives au total, dont 100 dans le test : c'est nettement plus que dans une version de 14 jours, mais la précision et le rappel gardent une variance
  non négligeable (un écart de quelques fenêtres entre deux méthodes peut venir du hasard).
- Le pic de fin de mois complet n'existe qu'en validation et en test (une seule occurrence dans la période) ; l'entraînement ne contient que sa version réduite (lundis).
- Les volumes (octets) sont tirés de lois log-normales ; ils ne sont pas calibrés sur un vrai fournisseur cloud.
- Pas de fuite d'étiquettes dans les logs (vérifié automatiquement), mais le comportement des attaques (adresse inconnue, bucket inhabituel, volume) est par construction
  détectable : l'objectif est de comparer des règles et un modèle, pas de mesurer une performance réelle.
