# Variables du modèle (Ghalia)

Unité d'analyse : un compte de service sur une fenêtre de 5 minutes (`window_id` = `compte@AAAA-MM-JJTHH:MM`, UTC, calculé avec `common.window_id`).
Toutes les variables viennent de `event_time` (jamais du timestamp Wazuh) et n'utilisent que des informations disponibles à la fin de la fenêtre. Code : `src/prepare.py`.

## Les 13 variables

| Variable | Définition | Pourquoi elle existe |
|---|---|---|
| `n_requests` | nombre d'événements du compte dans la fenêtre | Intensité de l'activité : peu d'événements en temps normal, des dizaines dans les attaques. Une règle Wazuh peut aussi la compter. |
| `log_bytes` | log(1 + octets lus par les `GetObject`) | Seule variable de volume. Elle voit le `low_and_slow` (20 à 40 Go par fenêtre avec peu de requêtes), qu'une règle Wazuh ne voit pas car elle n'additionne pas `bytes`. Le logarithme compresse l'échelle (de 0 à plusieurs dizaines de Go). |
| `n_objects` | nombre d'objets distincts (clés non vides) | Un téléchargement massif ou une énumération touche beaucoup d'objets différents. Attention : le batch d'analytics en lit aussi environ 80 par fenêtre (cas bénin difficile). |
| `n_buckets` | nombre de buckets distincts | L'énumération parcourt les 4 buckets ; un compte compromis touche des buckets inhabituels. |
| `rate_403` | part des événements refusés (403) | Énumération (environ 40 à 45 % de refus) et compte compromis (environ 20 %). Les rafales de 403 bénignes sont une source de fausses alertes. |
| `offhours_share` | part des événements en heures creuses (avant 06:00 ou à partir de 20:00 UTC, définition de `common.py`) | Scénario `off_hours_access`. Vaut 0 ou 1 en pratique, car les fenêtres de 5 min ne chevauchent pas ces frontières. |
| `n_list` | nombre de `ListBucket` | Énumération (55 à 70 % de `ListBucket`). `svc-monitor` en fait légitimement. |
| `n_ips` | nombre d'adresses IP sources distinctes | Un compte compromis apparaît souvent avec deux adresses dans la fenêtre. |
| `n_rare_ip` | nombre d'événements dont l'IP représentait moins de 1 % des événements du compte les jours précédents (ou était inconnue) | Compte utilisé depuis une adresse inhabituelle. Reste actif pendant toute l'attaque, contrairement à un simple « IP jamais vue » qui ne se déclenche qu'à la première fenêtre. |
| `n_rare_bucket` | même principe pour le bucket | Compte qui touche un bucket qu'il n'utilise (presque) jamais. |
| `bytes_vs_hist` | `log_bytes` moins log(1 + moyenne des octets lus par fenêtre active passée du compte) | Compare au comportement habituel du même compte : 1 Go est normal pour un compte et pas pour un autre. La fenêtre courante est exclue de la moyenne ; la première fenêtre d'un compte vaut 0. |
| `hour_sin`, `hour_cos` | heure de la journée encodée sur un cercle | Permettent d'apprendre les rythmes (une sauvegarde à 02:00 est normale). Deux variables car l'heure est cyclique (23:55 est proche de 00:00). |

## Non utilisées volontairement
- Le nom du compte : une variante avec encodage one-hot a été testée sur la validation (PR-AUC 0,985 contre 0,979, mêmes TP/FP/FN). Écartée, car le modèle plus simple se généralise à des comptes inconnus.
- `label`, `scenario`, `attack_manifest.csv` : jamais des variables (analyse d'erreurs uniquement).
- Le timestamp d'ingestion Wazuh.

## Précautions contre la fuite d'information
- L'historique (`n_rare_*`, `bytes_vs_hist`) n'utilise que les jours ou fenêtres précédents.
- La standardisation (régression logistique) est ajustée sur l'entraînement seul (elle est dans le pipeline).
- Seuil et hyperparamètres fixés sur la validation ; le test n'est évalué qu'une fois (tags git `frozen-before-test` et `evaluated-on-test`).

## Limites
- Démarrage à froid : `n_rare_*` vaut 0 le premier jour et tant qu'un compte a moins de 200 événements d'historique.
- Le calcul de l'historique exige de traiter le fichier depuis le début : `score.py` lit tout le fichier puis garde les fenêtres demandées.
- Les paramètres 1 % (rareté) et 200 (historique minimal) sont fixés a priori, non réglés.
