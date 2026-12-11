
import shutil
import time
from pathlib import Path

import duckdb


# ============================================================
# 1. CONFIGURATION DES CHEMINS
# ============================================================

FULL = Path(
    r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\full_dataset"
)

# Nouveau dossier pour l'export complet
OUT = Path(
    r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\export"
)

# Dossier temporaire DuckDB
TMP = Path(
    r"C:\Users\sarah\Downloads\IoT-23-Dataset\duckdb_temp_full"
)


# ============================================================
# 2. CONFIGURATION DES RESSOURCES
# ============================================================

MIN_FREE_GB = 60
RESERVE_GB = 20

# Limites de stockage et de mémoire DuckDB
MEMORY_LIMIT = "6GB"
THREADS = 2


# ============================================================
# 3. PREPARATION DES DOSSIERS
# ============================================================

OUT.mkdir(parents=True, exist_ok=True)
TMP.mkdir(parents=True, exist_ok=True)

# Vérifier l'espace disponible sur le disque
free_gb = shutil.disk_usage(OUT.anchor).free / 1024**3

print(f"Free space on {OUT.anchor}: {free_gb:.2f} GB")

if free_gb < MIN_FREE_GB:
    raise SystemExit(
        f"Not enough free space: "
        f"need at least {MIN_FREE_GB} GB."
    )

# Réserver une partie de l'espace disque
temp_cap_gb = int(free_gb - RESERVE_GB)

print(
    f"DuckDB temporary storage limit: "
    f"{temp_cap_gb} GiB"
)


# ============================================================
# 4. NETTOYAGE DES ANCIENS RESULTATS DU NOUVEL EXPORT
# ============================================================

# Attention : ce nettoyage concerne uniquement OUT
# donc processed/export_full/, pas processed/export/.

for name in [
    "quality_checks.csv",
    "minute_stats.parquet",
    "edges.parquet",
    "ip_stats.parquet",
    "_SUCCESS"
]:
    (OUT / name).unlink(missing_ok=True)


# ============================================================
# 5. LECTURE DES FICHIERS PARQUET
# ============================================================

pat = (FULL / "**" / "*.parquet").as_posix()


# ============================================================
# 6. INITIALISATION DE DUCKDB
# ============================================================

con = duckdb.connect(
    str(OUT / "agg.duckdb")
)

con.execute(
    f"SET memory_limit = '{MEMORY_LIMIT}'"
)

con.execute(
    f"SET threads = {THREADS}"
)

con.execute(
    "SET preserve_insertion_order = false"
)

con.execute(
    f"SET temp_directory = '{TMP.as_posix()}'"
)

con.execute(
    f"PRAGMA max_temp_directory_size = '{temp_cap_gb}GiB'"
)


t0 = time.time()


# ============================================================
# STEP 0 : CONTROLES QUALITE
# ============================================================

print("\nStep 0/4: sanity checks on byte and packet fields...")

checks = con.execute(f"""
    SELECT
        COUNT(*) AS total_rows,

        SUM(
            CASE
                WHEN orig_ip_bytes > 65535 * orig_pkts
                THEN 1 ELSE 0
            END
        ) AS orig_ip_bytes_above_65535_per_packet,

        SUM(
            CASE
                WHEN resp_ip_bytes > 65535 * resp_pkts
                THEN 1 ELSE 0
            END
        ) AS resp_ip_bytes_above_65535_per_packet,

        SUM(
            CASE
                WHEN orig_bytes > orig_ip_bytes
                THEN 1 ELSE 0
            END
        ) AS orig_bytes_above_orig_ip_bytes,

        SUM(
            CASE
                WHEN resp_bytes > resp_ip_bytes
                THEN 1 ELSE 0
            END
        ) AS resp_bytes_above_resp_ip_bytes,

        MAX(orig_ip_bytes) AS max_orig_ip_bytes,
        MAX(resp_ip_bytes) AS max_resp_ip_bytes,
        MAX(orig_pkts) AS max_orig_pkts

    FROM read_parquet('{pat}')
""").fetchdf()


checks.to_csv(
    OUT / "quality_checks.csv",
    index=False
)

print(checks.T.to_string(header=False))

print(f"Step 0 completed ({time.time() - t0:.0f}s)")


# ============================================================
# STEP 1 : STATISTIQUES PAR MINUTE POUR REDIS
# ============================================================

print("\nStep 1/4: per-minute counters (Redis)...")

con.execute(f"""
    COPY (

        SELECT
            scenario,

            date_trunc('minute', ts) AS minute,

            COUNT(*) AS flows,

            SUM(
                CASE
                    WHEN label_normalized = 'malicious'
                    THEN 1 ELSE 0
                END
            ) AS malicious_flows,

            CAST(
                COALESCE(SUM(orig_ip_bytes), 0)
                AS BIGINT
            ) AS orig_ip_bytes,

            COUNT(DISTINCT "id.orig_h") AS active_sources

        FROM read_parquet('{pat}')

        GROUP BY
            scenario,
            date_trunc('minute', ts)

        ORDER BY
            scenario,
            minute

    )
    TO '{(OUT / "minute_stats.parquet").as_posix()}'
    (FORMAT PARQUET)
""")

print(f"Step 1 completed ({time.time() - t0:.0f}s)")


# ============================================================
# STEP 2 : AGREGATION DE TOUTES LES COMMUNICATIONS
# ============================================================

print(
    "\nStep 2/4: aggregating ALL edges "
    "from the full dataset..."
)

con.execute(f"""
    CREATE OR REPLACE TABLE edges_all AS

    SELECT

        scenario,

        "id.orig_h" AS src_ip,

        "id.resp_h" AS dst_ip,

        proto,

        COUNT(*) AS flows,

        SUM(
            CASE
                WHEN label_normalized = 'malicious'
                THEN 1 ELSE 0
            END
        ) AS malicious_flows,

        CAST(
            COALESCE(SUM(orig_ip_bytes), 0)
            AS BIGINT
        ) AS orig_ip_bytes,

        CAST(
            COALESCE(SUM(resp_ip_bytes), 0)
            AS BIGINT
        ) AS resp_ip_bytes,

        MIN(ts) AS first_seen,

        MAX(ts) AS last_seen

    FROM read_parquet('{pat}')

    GROUP BY
        scenario,
        "id.orig_h",
        "id.resp_h",
        proto
""")


# Nombre total de communications agrégées
n_edges = con.execute(
    "SELECT COUNT(*) FROM edges_all"
).fetchone()[0]

print(f"Total aggregated edges: {n_edges:,}")

print(f"Step 2 completed ({time.time() - t0:.0f}s)")


# ============================================================
# STEP 3 : EXPORT DE TOUTES LES COMMUNICATIONS
# ============================================================

print(
    "\nStep 3/4: exporting ALL aggregated edges..."
)

con.execute(f"""
    COPY (

        SELECT *
        FROM edges_all

    )
    TO '{(OUT / "edges.parquet").as_posix()}'
    (FORMAT PARQUET)
""")

print("All aggregated edges exported successfully.")

print(f"Step 3 completed ({time.time() - t0:.0f}s)")


# ============================================================
# STEP 4 : STATISTIQUES PAR IP
# ============================================================

print(
    "\nStep 4/4: per-IP statistics (from ALL edges)..."
)

con.execute(f"""
    COPY (

        SELECT

            scenario,

            src_ip,

            SUM(flows) AS flows,

            SUM(malicious_flows) AS malicious_flows,

            COUNT(DISTINCT dst_ip) AS distinct_dst_ips,

            SUM(orig_ip_bytes) AS orig_ip_bytes

        FROM edges_all

        GROUP BY
            scenario,
            src_ip

    )
    TO '{(OUT / "ip_stats.parquet").as_posix()}'
    (FORMAT PARQUET)
""")

print(f"Step 4 completed ({time.time() - t0:.0f}s)")


# ============================================================
# 7. VERIFICATION FINALE
# ============================================================

exported = n_edges

coverage = (
    100 * exported / n_edges
    if n_edges > 0
    else 0
)

print("\n========================================")
print("           AGGREGATION FINISHED")
print("========================================")

print(f"Total aggregated edges : {n_edges:,}")
print(f"Total exported edges   : {exported:,}")
print(f"Export coverage        : {coverage:.1f}%")

print(f"\nTotal execution time: {time.time() - t0:.0f}s")


# Afficher la taille des fichiers générés
for name in [
    "minute_stats.parquet",
    "edges.parquet",
    "ip_stats.parquet"
]:

    file_path = OUT / name

    if file_path.exists():

        size_mb = file_path.stat().st_size / 1024**2

        print(f"{name}: {size_mb:.2f} MB")


# Fermer DuckDB
con.close()


# Créer le fichier de confirmation
(OUT / "_SUCCESS").write_text(
    "All steps finished successfully.\n"
)

print("\n_SUCCESS written.")

print(
    "agg.duckdb contains the intermediate edges_all table."
)

print("\nAggregation completed successfully!")
