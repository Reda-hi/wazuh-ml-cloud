# Synthèse de Ghalia : variables, modèles, seuil et résultats

## Cas et données
Le service surveillé est un stockage objet simulé, utilisé par 8 comptes de service sur 4 buckets (`backups`, `clients-pii`, `logs`, `public-assets`). Le risque étudié est l'exfiltration : par exemple, un compte compromis qui copie des données clients ou des sauvegardes.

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

## Comparaison avec les règles Wazuh de référence
Les deux configurations sont évaluées sur les mêmes 5 618 fenêtres de test, avec les mêmes étiquettes. Une fenêtre compte une seule fois, même si elle reçoit plusieurs alertes. La configuration « règles + ML » signale une fenêtre dès qu'une règle de référence (100101, 100102, 100110, 100111) ou la règle ML (100201) se déclenche.

| Configuration | Détectées (sur 100) | Manquées | Fausses alertes | Précision | Rappel |
|---|---|---|---|---|---|
| Règles seules | 63 | 37 | 119 | 0,346 | 0,630 |
| Règles + ML | 99 | 1 | 139 | 0,416 | 0,990 |
| ML seul | 96 | 4 | 34 | 0,738 | 0,960 |

| Scénario | Règles seules | Règles + ML | ML seul |
|---|---|---|---|
| Téléchargement massif | 13 / 38 | 38 / 38 | 38 / 38 |
| Énumération de buckets | 9 / 21 | 20 / 21 | 20 / 21 |
| Accès hors horaires | 18 / 18 | 18 / 18 | 17 / 18 |
| Compte compromis | 23 / 23 | 23 / 23 | 21 / 23 |

**Apport du ML.** L'ajout du ML détecte 36 fenêtres suspectes de plus, au prix de 20 fausses alertes supplémentaires. L'écart le plus net concerne les téléchargements lents (`low_and_slow`) : les règles en voient 1 sur 24, le ML 24 sur 24.

**Cas où les décisions diffèrent.** Dans la fenêtre `svc-reporting@2026-12-03T19:10`, le compte fait 35 requêtes et lit environ 40 Go de sauvegardes. Aucune règle ne se déclenche, car 100110 attend 50 lectures. Le modèle, qui tient compte du volume en octets, donne un score de 0,993.

**Ce que les règles apportent encore.** Trois fenêtres suspectes sont vues par les règles mais pas par le ML : un accès hors horaires (score 0,033) et deux cas de compte compromis signalés par l'adresse inconnue (scores 0,003 et 0,232). Une seule fenêtre échappe aux deux : une énumération de `svc-analytics` le 05/12 à 20:40.

**Fausses alertes.** Les règles en produisent 119, contre 34 pour le ML, dont 14 communes. La règle de téléchargement massif (100110) intervient dans 56 de ces fenêtres. Garder les deux réduit les cas manqués, mais ne réduit pas la charge d'analyse : le ML ajoute des alertes et ne filtre pas celles des règles.

## Limites
- Un événement qui déclenche 100101 ou 100102 n'entre pas dans les compteurs de 100110 et 100111, ce qui peut réduire les détections des règles de fréquence.
- Données simulées par des lois simples : les conclusions se limitent aux scénarios générés.
- Seulement 100 positives en test : un écart de quelques fenêtres peut venir du hasard.
- La précision baisse de 0,806 (validation) à 0,738 (test) : hyperparamètres et seuil ont été choisis sur la validation, donc ses chiffres sont légèrement optimistes, et le pic de fin de mois n'existe qu'en validation et en test.
- Le seuil est fragile : sur la validation la précision (0,806) dépasse à peine la cible (0,8). La courbe de l'effet du seuil dans Streamlit montre ce compromis.
- Les variables d'historique exigent les jours précédents (démarrage à froid, 200 événements minimum par compte).
- L'exploration initiale des variables (médianes par scénario) a porté sur tout le jeu, test compris. Elle était descriptive et n'a servi ni à choisir un modèle ni à régler le seuil, mais il faut le signaler.
