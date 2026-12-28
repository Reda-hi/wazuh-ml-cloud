# Scénarios du jeu de données (Ahmed Rida)

Jeu **simulé** : 8 comptes de service, 4 buckets, **25 jours** (2026-11-11 → 2026-12-05, UTC).
Unité d'analyse : un compte sur une fenêtre de 5 minutes. Une fenêtre est positive (`label = 1`) si elle
contient au moins un événement malveillant ; le nom du scénario est dans `labels.csv` (colonne `scenario`),
**jamais dans les logs**. Les épisodes sont planifiés pour que chaque scénario (et chaque variante) apparaisse
dans l'entraînement (15 jours), la validation (5 jours) et le test (5 jours).

Fenêtres positives : **446 sur 27 589 (1,62 %)** ; **111 épisodes malveillants** (détail dans `data/attack_manifest.csv`,
fichier de contrôle qui n'est jamais envoyé à Wazuh).

| Scénario | Épisodes (train / val / test) | Fenêtres positives (train / val / test) |
|---|---|---|
| mass_download | 38 (22 / 8 / 8) : burst 11/4/4, low_and_slow 11/4/4 | 89 / 36 / 38 |
| bucket_enumeration | 28 (16 / 6 / 6) : loud 8/3/3, quiet 8/3/3 | 51 / 19 / 21 |
| off_hours_access | 21 (13 / 4 / 4) | 57 / 14 / 18 |
| compromised_account | 24 (14 / 5 / 5) | 60 / 20 / 23 |

## 1. mass_download (téléchargement massif)
**Description.** Un compte lit beaucoup de données d'un coup. Deux variantes, volontairement différentes :
- `burst` : 0,18 à 0,40 lecture/s pendant 10 à 20 min (environ 55 à 120 `GetObject` par fenêtre), sur
  `clients-pii` (70 %) ou `backups` (30 %). Visible par une règle qui compte les événements.
- `low_and_slow` : 0,07 à 0,13 lecture/s pendant 15 à 25 min (environ 20 à 40 `GetObject` par fenêtre), mais
  sur de très gros objets du bucket `backups` (médiane ≈ 1 Go, soit 20 à 40 Go par fenêtre). **Invisible pour une règle de
  comptage raisonnable, visible dans le volume** : c'est le cas où le ML peut apporter quelque chose, puisqu'une règle
  Wazuh compte des événements mais n'additionne pas `bytes`.

**Fréquence.** 38 épisodes sur 25 jours. Comptes `svc-analytics`, `svc-reporting`, `svc-etl`, `svc-billing`, `svc-web` (burst) ;
`svc-etl`, `svc-analytics`, `svc-reporting` (low_and_slow). Heures 9h-18h (burst) et 9h-22h (low_and_slow) UTC.

**Exemples.**
`low_and_slow` (épisode E030, `svc-etl`, 2026-11-11 10:48 UTC, un objet de 1,7 Go) :
```json
{"log_source":"cloudsim-s3","event_time":"2026-11-11T10:48:57Z","account":"svc-etl","action":"GetObject","bucket":"backups","object_key":"db/2026-11-18.sql.gz","bytes":1764816473,"status_code":200,"src_ip":"10.10.10.52"}
```
`burst` (épisode E009, `svc-billing`, 2026-11-12 09:30 UTC, 249 lectures en une vingtaine de minutes) :
```json
{"log_source":"cloudsim-s3","event_time":"2026-11-12T09:30:50Z","account":"svc-billing","action":"GetObject","bucket":"backups","object_key":"files/2026-11-15.tar.gz","bytes":186479210,"status_code":200,"src_ip":"10.10.10.74"}
```

## 2. bucket_enumeration (énumération de buckets)
**Description.** Un compte liste les 4 buckets et tente des lectures au hasard : beaucoup de `403` et `404`.
- `loud` : 0,30 à 0,60 événement/s pendant 5 à 15 min (90 à 180 événements par fenêtre), 55 % de `ListBucket`, environ 45 % de refus.
- `quiet` : 0,06 à 0,10 événement/s pendant 10 à 20 min (18 à 30 événements par fenêtre), 70 % de `ListBucket`, 40 % de refus.

**Fréquence.** 28 épisodes, tous comptes sauf `svc-monitor` (qui fait légitimement du `ListBucket` sur tous les buckets).
Heures 8h-22h UTC.

**Exemples.**
`loud` (E042, `svc-billing`, 2026-11-12 10:00 UTC, 130 événements) :
```json
{"log_source":"cloudsim-s3","event_time":"2026-11-12T10:00:30Z","account":"svc-billing","action":"GetObject","bucket":"backups","object_key":"archive/old-033.tar.gz","bytes":0,"status_code":403,"src_ip":"10.10.10.74"}
```
`quiet` (E056, `svc-backup`, 2026-11-14 11:11 UTC, 72 événements) :
```json
{"log_source":"cloudsim-s3","event_time":"2026-11-14T11:11:28Z","account":"svc-backup","action":"GetObject","bucket":"clients-pii","object_key":"customers/cust_01156.json","bytes":0,"status_code":403,"src_ip":"10.10.10.30"}
```

## 3. off_hours_access (accès hors horaires)
**Description.** Un compte « de bureau » travaille la nuit (00h-05h UTC), avec ses buckets et son adresse habituels :
seule l'heure est anormale. 0,10 à 0,20 événement/s pendant 10 à 25 min (30 à 60 événements par fenêtre).

**Fréquence.** 21 épisodes, comptes `svc-analytics`, `svc-billing`, `svc-reporting`. Les comptes qui travaillent légitimement
la nuit (`svc-backup`, `svc-etl`, `svc-logging`, `svc-monitor`) ne sont jamais utilisés pour ce scénario.

**Exemple** (E073, `svc-billing`, 2026-11-11 03:02 UTC, 87 événements) :
```json
{"log_source":"cloudsim-s3","event_time":"2026-11-11T03:02:40Z","account":"svc-billing","action":"GetObject","bucket":"clients-pii","object_key":"customers/cust_00388.json","bytes":27367,"status_code":200,"src_ip":"10.10.10.74"}
```

## 4. compromised_account (compte compromis)
**Description.** Un compte est utilisé depuis une adresse jamais vue (`203.0.113.41-90` ou `198.51.100.10-90`) et touche des buckets
qu'il n'utilise jamais (ex. `svc-billing` sur `logs`). 0,08 à 0,17 événement/s pendant 10 à 25 min (25 à 50 événements par
fenêtre) : 75 % `GetObject`, 15 % `ListBucket`, 8 % `PutObject`, 2 % `DeleteObject` ; environ 20 % de `403` et 10 % de `404`.

**Fréquence.** 24 épisodes, comptes `svc-web`, `svc-logging`, `svc-analytics`, `svc-billing`, `svc-reporting`, `svc-etl`, 8h-20h UTC.

**Exemple** (E090, `svc-analytics`, 2026-11-11 14:36 UTC, 116 événements : adresse inconnue et bucket `clients-pii` jamais utilisé par ce compte) :
```json
{"log_source":"cloudsim-s3","event_time":"2026-11-11T14:36:51Z","account":"svc-analytics","action":"PutObject","bucket":"clients-pii","object_key":"customers/cust_00030.json","bytes":290446,"status_code":200,"src_ip":"203.0.113.74"}
```

## Activité bénigne « bruyante » (cas négatifs difficiles)
Ces profils ressemblent à des attaques mais sont étiquetés `normal`. Sauvegarde nocturne, test de restauration, batch d'analytics, rapport du vendredi et rafales de 403 sont présents dans les trois découpages ; seules les facturations font exception (voir les limites) :

| Profil | Compte | Quand | Ce qui ressemble à une attaque |
|---|---|---|---|
| Sauvegarde nocturne | svc-backup | tous les jours vers 02:00 UTC, 60 à 90 min | 250 à 350 événements, 85 % de `PutObject` de ≈ 180 Mo, hors horaires |
| Test de restauration | svc-backup | samedis vers 04:00 UTC (14, 21, 28/11 et 05/12) | 8 à 15 `GetObject` d'environ 1 Go chacun |
| Batch d'analytics | svc-analytics | jours ouvrés vers 14:00 UTC, 30 à 45 min | 500 à 700 lectures d'objets distincts (≈ 80 par fenêtre, comme un `burst`) |
| Pic de fin de mois | svc-billing | 2026-11-30 (validation) et 2026-12-01 (test), 3 h | environ 1 500 lectures de `clients-pii` |
| Facturation du lundi | svc-billing | lundis 16 et 23/11 (entraînement), vers 10:00 UTC | 350 à 450 lectures de `clients-pii` (version réduite du pic de fin de mois) |
| Rapport hebdomadaire | svc-reporting | vendredis 13, 20, 27/11 et 04/12 vers 17:00 UTC, 40 min | 280 à 340 lectures de `clients-pii` et `logs`, quelques connexions depuis l'adresse partenaire `203.0.113.10-40` |
| Rafales de 403 | tous | 1 à 2 fois par jour | 6 à 14 refus en 1 à 2 minutes (mauvaise permission après un déploiement) |

Autre bruit : environ 1 % des événements viennent d'une adresse interne secondaire (`10.10.20.x`) ; `svc-monitor` fait du `ListBucket` sur tous les buckets.

## Limites connues
- Les attaques sont générées par des lois simples : les conclusions ne valent que pour ces scénarios.
- Le pic de fin de mois (1 500 lectures) n'apparaît qu'en validation (30/11) et en test (01/12), pas en entraînement : le modèle n'y voit que la version réduite du lundi.
  C'est volontaire (un fin de mois par période de 25 jours), et cela permet de mesurer les fausses alertes sur un comportement bénin rare.
- Le test contient une journée de week-end (samedi 05/12), un vendredi et un début de mois ; l'entraînement contient 2 week-ends (4 jours) et la validation 1 week-end (2 jours).
- Taux de positifs : 1,55 % (train), 1,65 % (val), 1,78 % (test), soit entre 1 et 2 % dans chaque découpage.
