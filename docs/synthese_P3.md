# Synthèse P3 : variables, modèles, seuil et résultats

## Cas et données
Exfiltration de données détectée par un volume inhabituel de lectures dans des journaux d'accès au stockage objet simulés. Unité d'analyse : un compte de service sur 5 minutes. 27 589 fenêtres, 446 positives (1,62 %). Découpage chronologique par jours entiers : entraînement 15 jours (257 positives), validation 5 jours (89), test 5 jours (100).

## Variables
13 variables (détail dans `docs/features.md`) : volume et rythme (`n_requests`, `log_bytes`, `n_objects`, `n_buckets`, `n_list`, `n_ips`), refus (`rate_403`), horaire (`offhours_share`, `hour_sin`, `hour_cos`) et écart au comportement habituel du compte, calculé sur l'historique seul (`n_rare_ip`, `n_rare_bucket`, `bytes_vs_hist`). Aucune étiquette ni nom de scénario n'entre dans les variables.

## Modèles et hyperparamètres
Deux modèles entraînés sur les mêmes données d'entraînement, comparés sur la même validation (critère : PR-AUC, adaptée aux positifs rares), graine 42.

| Modèle | Grille | Meilleure configuration | PR-AUC validation |
|---|---|---|---|
| Régression logistique (standardisation, `class_weight=balanced`) | C ∈ {0,01 ; 0,1 ; 1 ; 10 ; 100} | C = 10 | 0,823 |
| Forêt aléatoire (`class_weight=balanced_subsample`) | `n_estimators` {200, 400} × `max_depth` {None, 8, 16} × `min_samples_leaf` {1, 3, 5} | 200 arbres, profondeur 16, 3 échantillons min. par feuille | 0,979 |

La forêt aléatoire est retenue. Une variante ajoutant le compte (one-hot) donne 0,985 pour la forêt avec les mêmes TP/FP/FN en validation : elle est écartée au profit du modèle plus simple.

## Seuil
Seuil 0,3395 : rappel maximal avec une précision d'au moins 0,8 sur la validation (TP 87, FP 21, FN 2, précision 0,806, rappel 0,978). Modèle et seuil ont été figés (empreintes SHA-256, tag git `frozen-before-test`) avant toute évaluation sur le test.

## Résultats sur le test (une seule évaluation)
PR-AUC 0,966. TP 96, FP 34, FN 4, TN 5 484. Précision 0,738, rappel 0,960, F1 0,835.

| Scénario | Détectées / positives |
|---|---|
| mass_download | 38 / 38 (burst 14/14, low_and_slow 24/24) |
| bucket_enumeration | 20 / 21 (loud 9/9, quiet 11/12) |
| off_hours_access | 17 / 18 |
| compromised_account | 21 / 23 |

Erreurs : 22 des 34 fausses alertes tombent le 1er décembre, jour du pic de facturation de fin de mois, et 18 concernent `svc-billing`. C'est cohérent avec un comportement bénin rare, jamais vu en entraînement (seule sa version réduite du lundi y figure). Parmi les 4 cas manqués, 3 sont des fenêtres de 1 à 2 requêtes (probablement un seul événement malveillant au milieu d'une activité normale, indiscernable à cette échelle) et 1 est une fenêtre hors horaires de 6 requêtes (score 0,033).

Comparaison avec les règles Wazuh de référence : [à compléter avec les résultats de P4. Le point à examiner est `low_and_slow` (24/24 détectées par le ML), qu'une règle de comptage ne voit pas.]

## Limites
- Données simulées par des lois simples : les conclusions se limitent aux scénarios générés.
- Seulement 100 positives en test : un écart de quelques fenêtres peut venir du hasard.
- La précision baisse de 0,806 (validation) à 0,738 (test) : hyperparamètres et seuil ont été choisis sur la validation, donc ses chiffres sont légèrement optimistes, et le pic de fin de mois n'existe qu'en validation et en test.
- Le seuil est fragile : sur la validation la précision (0,806) dépasse à peine la cible (0,8). La courbe de l'effet du seuil dans Streamlit montre ce compromis.
- Les variables d'historique exigent les jours précédents (démarrage à froid, 200 événements minimum par compte).
- L'exploration initiale des variables (médianes par scénario) a porté sur tout le jeu, test compris. Elle était descriptive et n'a servi ni à choisir un modèle ni à régler le seuil, mais il faut le signaler.
