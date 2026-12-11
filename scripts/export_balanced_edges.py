
from pathlib import Path
import shutil
import duckdb
import math


# ============================================================
# 1. CONFIGURATION
# ============================================================

OUT = Path(
    r"C:\Users\sarah\Downloads\IoT-23-Dataset"
    r"\processed\export"
)

DB_PATH = OUT / "agg.duckdb"

# Nouveau fichier : on ne touche pas à l'ancien export.
TARGET = OUT / "edges_representative.parquet"

# Fichier temporaire pendant la création.
TEMP_TARGET = OUT / "edges_representative.tmp.parquet"

# Dossier temporaire DuckDB.
TMP = OUT / "duckdb_temp_sampling"

TARGET_EDGES = 2_000_000

MEMORY_LIMIT = "4GB"
THREADS = 2

# Graine fixe pour obtenir une sélection reproductible.
SEED = 20261210


# ============================================================
# 2. VERIFICATIONS
# ============================================================

if not DB_PATH.exists():
    raise FileNotFoundError(f"Database introuvable : {DB_PATH}")

if TARGET.exists():
    raise FileExistsError(
        f"Le nouveau fichier existe déjà : {TARGET}\n"
        "Renomme-le ou supprime-le manuellement après vérification."
    )

if TEMP_TARGET.exists():
    TEMP_TARGET.unlink()

TMP.mkdir(parents=True, exist_ok=True)

free_gb = shutil.disk_usage(OUT).free / (1024 ** 3)

print(f"Free disk space: {free_gb:.2f} GB")

if free_gb < 15:
    raise RuntimeError(
        "Espace disque insuffisant. "
        "Il faut au moins 15 GB libres pour cette opération."
    )


# ============================================================
# 3. INITIALISATION DUCKDB
# ============================================================

con = duckdb.connect(str(DB_PATH), read_only=True)

con.execute(f"SET memory_limit = '{MEMORY_LIMIT}'")
con.execute(f"SET threads = {THREADS}")
con.execute("SET preserve_insertion_order = false")
con.execute(f"SET temp_directory = '{TMP.as_posix()}'")
con.execute("PRAGMA max_temp_directory_size = '30GiB'")


try:

    print("\n========================================")
    print("   REPRESENTATIVE EDGES EXPORT")
    print("========================================")

    # --------------------------------------------------------
    # STEP 1 : VERIFIER LA POPULATION
    # --------------------------------------------------------

    print("\nStep 1/5: checking full population...")

    total_edges = con.execute("""
        SELECT COUNT(*)
        FROM edges_all
    """).fetchone()[0]

    print(f"Total source edges: {total_edges:,}")

    if total_edges == 0:
        raise RuntimeError("La table edges_all est vide.")

    if TARGET_EDGES >= total_edges:
        raise RuntimeError(
            "La taille cible doit être inférieure "
            "au nombre total d'edges."
        )

    # --------------------------------------------------------
    # STEP 2 : COMPTER LES GROUPES
    # --------------------------------------------------------

    print("\nStep 2/5: calculating strata...")

    groups = con.execute("""
        SELECT
            scenario,
            proto,
            CASE
                WHEN malicious_flows > 0 THEN 'malicious'
                ELSE 'benign'
            END AS edge_class,
            COUNT(*) AS edge_count

        FROM edges_all

        GROUP BY
            scenario,
            proto,
            edge_class

        ORDER BY
            scenario,
            proto,
            edge_class
    """).fetchall()

    number_of_groups = len(groups)

    print(f"Number of strata: {number_of_groups}")

    if number_of_groups > TARGET_EDGES:
        raise RuntimeError(
            "Il y a plus de groupes que d'edges disponibles "
            "dans l'échantillon."
        )

    # --------------------------------------------------------
    # STEP 3 : CALCULER LES QUOTAS
    # --------------------------------------------------------

    print("\nStep 3/5: calculating proportional quotas...")

    # Chaque groupe reçoit au minimum une edge.
    quotas = {
        (scenario, proto, edge_class): 1
        for scenario, proto, edge_class, count in groups
    }

    counts = {
        (scenario, proto, edge_class): int(count)
        for scenario, proto, edge_class, count in groups
    }

    remaining = TARGET_EDGES - number_of_groups

    # Répartition proportionnelle avec méthode des
    # plus grands restes et respect des capacités.
    while remaining > 0:

        active = [
            key for key in quotas
            if quotas[key] < counts[key]
        ]

        if not active:
            raise RuntimeError(
                "Impossible d'atteindre le nombre cible d'edges."
            )

        total_weight = sum(counts[key] for key in active)

        allocations = []
        allocated = 0

        for key in active:

            ideal = remaining * counts[key] / total_weight
            addition = min(
                math.floor(ideal),
                counts[key] - quotas[key]
            )

            allocations.append(
                (key, addition, ideal - math.floor(ideal))
            )

            allocated += addition

        for key, addition, remainder in allocations:
            quotas[key] += addition

        remaining -= allocated

        if remaining == 0:
            break

        # Distribuer les unités restantes selon les plus grands
        # restes, sans dépasser la taille d'un groupe.
        allocations.sort(
            key=lambda item: (-item[2], str(item[0]))
        )

        progress = 0

        for key, addition, remainder in allocations:

            if remaining == 0:
                break

            if quotas[key] < counts[key]:
                quotas[key] += 1
                remaining -= 1
                progress += 1

        if allocated == 0 and progress == 0:
            raise RuntimeError("Calcul des quotas bloqué.")

    quota_rows = [
        (scenario, proto, edge_class, quotas[(scenario, proto, edge_class)])
        for scenario, proto, edge_class, count in groups
    ]

    print("\nQuota distribution:")

    for scenario, proto, edge_class, count in groups:
        key = (scenario, proto, edge_class)

        print(
            f"{scenario} | {proto} | {edge_class}: "
            f"{count:,} -> {quotas[key]:,}"
        )

    print(
        "\nTotal planned edges:",
        sum(quotas.values())
    )

    # --------------------------------------------------------
    # STEP 4 : SELECTION ALEATOIRE STRATIFIEE
    # --------------------------------------------------------

    print("\nStep 4/5: selecting representative edges...")

    con.register(
        "sampling_quotas",
        __import__("pandas").DataFrame(
            quota_rows,
            columns=[
                "scenario",
                "proto",
                "edge_class",
                "quota"
            ]
        )
    )

    # Le hash fournit un ordre pseudo-aléatoire reproductible.
    # Contrairement à ORDER BY flows DESC, il ne favorise
    # pas les communications ayant le plus de flows.

    query = f"""
        COPY (

            WITH classified AS (

                SELECT
                    *,
                    CASE
                        WHEN malicious_flows > 0 THEN 'malicious'
                        ELSE 'benign'
                    END AS edge_class

                FROM edges_all

            ),

            ranked AS (

                SELECT
                    *,
                    ROW_NUMBER() OVER (

                        PARTITION BY
                            scenario,
                            proto,
                            edge_class

                        ORDER BY
                            hash(
                                scenario,
                                src_ip,
                                dst_ip,
                                proto,
                                {SEED}
                            ),
                            src_ip,
                            dst_ip

                    ) AS rn

                FROM classified

            )

            SELECT
                r.* EXCLUDE (rn)

            FROM ranked r

            INNER JOIN sampling_quotas q

                ON r.scenario = q.scenario
                AND r.proto = q.proto
                AND r.edge_class = q.edge_class

            WHERE r.rn <= q.quota

        )

        TO '{TEMP_TARGET.as_posix()}'
        (FORMAT PARQUET)
    """

    con.execute(query)

    con.unregister("sampling_quotas")

    # Renommer uniquement après export réussi.
    TEMP_TARGET.replace(TARGET)

    print("Selection completed successfully.")

    # --------------------------------------------------------
    # STEP 5 : AUDIT DU NOUVEAU PARQUET
    # --------------------------------------------------------

    print("\nStep 5/5: auditing exported data...")

    result = con.execute(f"""
        SELECT
            COUNT(*) AS total_edges,
            SUM(flows) AS total_flows,
            SUM(malicious_flows) AS malicious_flows,
            SUM(flows - malicious_flows) AS benign_flows

        FROM read_parquet('{TARGET.as_posix()}')
    """).fetchdf()

    print("\n========== GLOBAL RESULTS ==========")
    print(result.to_string(index=False))

    print("\n========== DISTRIBUTION PAR CLASSE ==========")

    print(con.execute(f"""
        SELECT
            edge_class,
            COUNT(*) AS edges,
            SUM(flows) AS flows,
            SUM(malicious_flows) AS malicious_flows

        FROM read_parquet('{TARGET.as_posix()}')

        GROUP BY edge_class
        ORDER BY edge_class
    """).fetchdf().to_string(index=False))

    print("\n========== DISTRIBUTION PAR SCENARIO ==========")

    print(con.execute(f"""
        SELECT
            scenario,
            COUNT(*) AS edges,
            SUM(flows) AS flows

        FROM read_parquet('{TARGET.as_posix()}')

        GROUP BY scenario
        ORDER BY edges DESC
    """).fetchdf().to_string(index=False))

    print("\n========== DISTRIBUTION PAR PROTO ==========")

    print(con.execute(f"""
        SELECT
            proto,
            COUNT(*) AS edges,
            SUM(flows) AS flows

        FROM read_parquet('{TARGET.as_posix()}')

        GROUP BY proto
        ORDER BY edges DESC
    """).fetchdf().to_string(index=False))

    exported_edges = con.execute(f"""
        SELECT COUNT(*)
        FROM read_parquet('{TARGET.as_posix()}')
    """).fetchone()[0]

    size_mb = TARGET.stat().st_size / (1024 ** 2)

    print("\n========================================")
    print("       EXPORT TERMINE")
    print("========================================")

    print(f"Source edges : {total_edges:,}")
    print(f"Exported edges : {exported_edges:,}")
    print(f"Coverage by edge count : {100 * exported_edges / total_edges:.4f}%")
    print(f"Output size : {size_mb:.2f} MB")
    print(f"Output file : {TARGET}")

finally:
    con.close()
