# IoT Sentinel

Plateforme d'analyse des communications d'objets connectés (IoT) construite sur le jeu de données
**IoT-23** (23 captures, 325 309 946 flux réseau). Projet Big Data Analytics, Master 2 Génie Logiciel,
Université M'hamed Bougara de Boumerdès, 2026/2027.

**Auteurs :** HAMI Sarah Fatma Zahra, ZITOUNI Sarah — **Encadrant :** C. Salmi

## Architecture

```
Fichiers Zeek (conn.log.labeled, 23 captures)
      |  parser + nettoyage (notebook 02)
      v
Parquet : 3 268 fichiers, 325 309 946 flux
      |
      +--> échantillon stratifié (2 002 850 flux) --> MongoDB (collection flows)
      |                                          \--> Random Forest (notebook 06)
      |
      +--> agrégations DuckDB (scripts/aggregate_for_graph.py)
                +--> minute_stats --> Redis (Hashes, Sorted Sets, Streams, alertes)
                +--> ip_stats + edges_all --> sélection (export_graph_v1.py) --> Neo4j

Tableau de bord Streamlit : MongoDB + Redis + Neo4j + modèle ML
```

| Base | Rôle |
|---|---|
| MongoDB | Stockage de l'échantillon de flux, requêtes d'agrégation, index |
| Neo4j | Graphe de communication entre hôtes (graphe réduit par sélection des relations) |
| Redis | Statistiques par minute, replay par Streams, alertes sur fenêtres de 5 minutes |

## Résultats principaux

- MongoDB : 2 002 850 documents ; les 4 index accélèrent les requêtes de 2,6x à 620x.
- Neo4j : 283 millions d'arêtes réduites à 897 363 relations (897 035 nœuds), les 12 « hubs » restant décrits par
  leurs propriétés calculées sur les données complètes.
- Random Forest évalué sur 3 captures jamais vues : ROC-AUC 0,9187, rappel malveillant 0,9994,
  **rappel bénin 0,2057**, F1 macro 0,5985.
- Cause identifiée (notebooks 06 et 07) : le même comportement (scan Telnet d'un paquet) est étiqueté bénin
  dans certaines captures et malveillant dans d'autres ; ces flux représentent **97,8 %** des flux bénins du jeu.
  Une division aléatoire donnerait F1 macro 0,944, un résultat optimiste dû à la fuite de données.

## Structure du dépôt

```
dashboard/            application Streamlit (Overview.py + pages/ + services/)
notebooks/            exploration, nettoyage, échantillon, MongoDB, EDA, graphe, ML, audit des labels
scripts/              agrégation, export du graphe, chargement MongoDB et Neo4j, statistiques globales
src/redis/            chargement, publication, consommation des Streams, tests et audit Redis
src/graph/            requêtes Cypher d'exploration
ml/models/            modèle entraîné (random_forest.joblib) et ses métadonnées
reports/              tableaux (CSV) et figures produits par les notebooks
data/export/          dataset_stats.json (les fichiers Parquet ne sont pas versionnés)
docker-compose.yml    MongoDB, Neo4j et Redis
```

## Notebooks (ordre de lecture)

| Notebook | Contenu |
|---|---|
| `01_dataset_exploration` | Recherche des 23 fichiers `conn.log.labeled`, analyse du format Zeek |
| `02_data_parsing_cleaning` | Parser, nettoyage, conversion en 3 268 fichiers Parquet, contrôles qualité |
| `03_create_sample` | Échantillon stratifié (2 002 850 flux) avec `sample_weight` |
| `04_mongodb_benchmark` | Chargement MongoDB, évaluation des index, 8 requêtes d'agrégation |
| `05_eda_full_dataset` | Analyse exploratoire du jeu complet |
| `05_graph_data_analysis` | Analyse des arêtes et des hubs pour concevoir le graphe Neo4j |
| `06_ml_training` | Random Forest, évaluation par scénarios, diagnostic, comparaison des protocoles |
| `07_label_audit` | Audit de la cohérence des labels sur le jeu complet |

## Prérequis

- Python 3, Docker et Docker Compose.
- Au moins 15 Go d'espace disque pour les fichiers Parquet et 8 Go de mémoire vive.

## Données

Le jeu de données n'est pas fourni dans le dépôt (plusieurs Go). Il faut télécharger **IoT-23 (fichiers
d'origine `conn.log.labeled`, pas les CSV prétraités)**, puis exécuter dans l'ordre les notebooks 01, 02 et 03.
Ils produisent le dossier `full_dataset/` (Parquet) et `data/sample/sample.parquet`.

> Les chemins des données sont définis en tête de plusieurs scripts (variables `BASE_DIR` / `OUT`) :
> adaptez-les à votre machine avant de les lancer.

## Installation et exécution

```bash
pip install -r requirements.txt
cp .env.example .env            # puis adapter les valeurs si nécessaire
docker compose up -d            # MongoDB, Neo4j, Redis

# MongoDB
python scripts/load_mongo.py

# Agrégations puis Neo4j
python scripts/aggregate_for_graph.py
python scripts/export_graph_v1.py
python scripts/load_neo4j.py

# Redis
python src/redis/load_redis.py
python src/redis/publish_minute_streams.py
python src/redis/consume_minute_streams.py
python src/redis/test_redis_data.py        # vérification

# Statistiques globales puis tableau de bord
python scripts/compute_dataset_stats.py    # copier le JSON produit dans data/export/
streamlit run dashboard/Overview.py
```

## Limites connues

- Le modèle détecte très bien les flux malveillants mais ne reconnaît que 20,6 % des flux bénins de captures
  jamais vues : il ne doit pas être présenté comme un détecteur fiable du trafic bénin (voir notebooks 06 et 07).
- Les graphes et compteurs Neo4j décrivent le graphe exporté (sélection d'arêtes), pas le jeu complet.
- Les statistiques de protocoles, états et ports de la page Security sont calculées sur l'échantillon MongoDB.
- Le mot de passe Neo4j du `docker-compose.yml` est un mot de passe de démonstration.
