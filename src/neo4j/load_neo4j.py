
import os
from pathlib import Path
from math import ceil

from dotenv import load_dotenv
from neo4j import GraphDatabase
import pyarrow.parquet as pq


# ==========================================
# 1. CHARGEMENT DU FICHIER .env
# ==========================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


# ==========================================
# 2. CONFIGURATION NEO4J
# ==========================================

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD")

if not NEO4J_PASSWORD:
    raise ValueError(
        "La variable NEO4J_PASSWORD est introuvable dans .env"
    )


# ==========================================
# 3. CONFIGURATION PARQUET
# ==========================================

PARQUET_PATH = (
    r"C:\Users\sarah\Downloads\IoT-23-Dataset"
    r"\processed\export\edges_balanced.parquet"
)

BATCH_SIZE = 1000


# ==========================================
# 4. CONNEXION NEO4J
# ==========================================

driver = GraphDatabase.driver(
    NEO4J_URI,
    auth=(NEO4J_USER, NEO4J_PASSWORD)
)


def verify_connection():
    driver.verify_connectivity()
    print("Connexion Neo4j reussie !")


# ==========================================
# 5. CONTRAINTE D'UNICITE
# ==========================================

def create_constraints():

    query = """
    CREATE CONSTRAINT host_key_unique IF NOT EXISTS
    FOR (h:Host)
    REQUIRE h.key IS UNIQUE
    """

    with driver.session() as session:
        session.run(query).consume()

    print("Contrainte d'unicite verifiee !")


# ==========================================
# 6. LECTURE DU FICHIER PARQUET
# ==========================================

def read_parquet_batches():

    if not Path(PARQUET_PATH).exists():
        raise FileNotFoundError(
            f"Fichier Parquet introuvable : {PARQUET_PATH}"
        )

    parquet_file = pq.ParquetFile(PARQUET_PATH)

    for batch in parquet_file.iter_batches(
        batch_size=BATCH_SIZE
    ):
        yield batch.to_pylist()


# ==========================================
# 7. PREPARATION DES DONNEES
# ==========================================

def prepare_batch(batch):

    prepared_rows = []

    for row in batch:

        scenario = row["scenario"]
        src_ip = row["src_ip"]
        dst_ip = row["dst_ip"]
        proto = row["proto"]

        # Identifiants uniques des hotes
        src_key = f"{scenario}|{src_ip}"
        dst_key = f"{scenario}|{dst_ip}"

        # Identifiant unique de la communication
        edge_key = (
            f"{scenario}|{src_ip}|{dst_ip}|{proto}"
        )

        prepared_row = {
            "scenario": scenario,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "proto": proto,

            "src_key": src_key,
            "dst_key": dst_key,
            "edge_key": edge_key,

            "flows": row["flows"],
            "malicious_flows": row["malicious_flows"],

            "orig_ip_bytes": row["orig_ip_bytes"],
            "resp_ip_bytes": row["resp_ip_bytes"],

            "first_seen": (
                row["first_seen"].isoformat()
                if row["first_seen"] is not None
                else None
            ),

            "last_seen": (
                row["last_seen"].isoformat()
                if row["last_seen"] is not None
                else None
            ),

            "edge_class": row["edge_class"]
        }

        prepared_rows.append(prepared_row)

    return prepared_rows


# ==========================================
# 8. REQUETE CYPHER D'IMPORTATION
# ==========================================

CYPHER_BATCH_QUERY = """

UNWIND $rows AS row

MERGE (src:Host {key: row.src_key})
ON CREATE SET
    src.scenario = row.scenario,
    src.ip = row.src_ip

MERGE (dst:Host {key: row.dst_key})
ON CREATE SET
    dst.scenario = row.scenario,
    dst.ip = row.dst_ip

MERGE (src)-[r:COMMUNICATES {key: row.edge_key}]->(dst)

SET
    r.proto = row.proto,
    r.flows = row.flows,
    r.malicious_flows = row.malicious_flows,
    r.orig_ip_bytes = row.orig_ip_bytes,
    r.resp_ip_bytes = row.resp_ip_bytes,
    r.first_seen = row.first_seen,
    r.last_seen = row.last_seen,
    r.edge_class = row.edge_class

"""


# ==========================================
# 9. IMPORTATION D'UN LOT
# ==========================================

def import_batch(tx, rows):

    result = tx.run(
        CYPHER_BATCH_QUERY,
        rows=rows
    )

    summary = result.consume()

    return {
        "nodes_created": summary.counters.nodes_created,
        "relationships_created": (
            summary.counters.relationships_created
        )
    }


# ==========================================
# 10. IMPORTATION COMPLETE
# ==========================================

def load_data():

    print("\n========== IMPORTATION NEO4J ==========\n")

    verify_connection()

    create_constraints()

    parquet_file = pq.ParquetFile(PARQUET_PATH)

    total_rows = parquet_file.metadata.num_rows

    total_batches = ceil(total_rows / BATCH_SIZE)

    print(f"Nombre de lignes : {total_rows:,}")
    print(f"Taille d'un lot : {BATCH_SIZE}")
    print(f"Nombre de lots : {total_batches:,}")

    rows_processed = 0
    nodes_created = 0
    relationships_created = 0

    with driver.session() as session:

        for batch_number, batch in enumerate(
            read_parquet_batches(),
            start=1
        ):

            prepared_rows = prepare_batch(batch)

            stats = session.execute_write(
                import_batch,
                prepared_rows
            )

            rows_processed += len(prepared_rows)

            nodes_created += stats["nodes_created"]

            relationships_created += (
                stats["relationships_created"]
            )

            # Afficher la progression tous les 50 lots
            if (
                batch_number % 50 == 0
                or batch_number == total_batches
            ):

                percentage = (
                    rows_processed / total_rows
                ) * 100

                print(
                    f"Lots : {batch_number}/{total_batches} "
                    f"| Lignes : {rows_processed:,}/{total_rows:,} "
                    f"| Progression : {percentage:.1f}%"
                )

    print("\n========== IMPORTATION TERMINEE ==========")

    print(f"Lignes traitees : {rows_processed:,}")
    print(f"Noeuds crees : {nodes_created:,}")
    print(
        f"Relations creees : {relationships_created:,}"
    )


# ==========================================
# 11. EXECUTION DU CHARGEMENT
# ==========================================

if __name__ == "__main__":

    try:
        load_data()

    finally:
        driver.close()
        print("\nConnexion Neo4j fermee.")
