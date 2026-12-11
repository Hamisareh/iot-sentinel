
from pathlib import Path
from collections import defaultdict

import pyarrow.parquet as pq


# =====================================================
# 1. CONFIGURATION
# =====================================================

PARQUET_PATH = Path(
    r"C:\Users\sarah\Downloads\IoT-23-Dataset"
    r"\processed\export\edges_representative.parquet"
)

# Nombre de flows dans le dataset original
TOTAL_RAW_FLOWS = 251_741_000

BATCH_SIZE = 10_000


# =====================================================
# 2. VERIFICATION DU FICHIER
# =====================================================

if not PARQUET_PATH.exists():
    raise FileNotFoundError(
        f"Fichier introuvable : {PARQUET_PATH}"
    )

parquet_file = pq.ParquetFile(PARQUET_PATH)

total_edges = parquet_file.metadata.num_rows

print("\n==============================================")
print("       IOT SENTINEL - BALANCED EDGES AUDIT")
print("==============================================")

print(f"\nNombre total d'Edges : {total_edges:,}")


# =====================================================
# 3. INITIALISATION DES STATISTIQUES
# =====================================================

class_stats = defaultdict(lambda: {
    "edges": 0,
    "flows": 0,
    "malicious_flows": 0,
    "benign_flows": 0
})

scenario_stats = defaultdict(lambda: {
    "edges": 0,
    "flows": 0,
    "malicious_flows": 0
})

protocol_stats = defaultdict(lambda: {
    "edges": 0,
    "flows": 0,
    "malicious_flows": 0
})

total_flows = 0
total_malicious_flows = 0
total_benign_flows = 0


# =====================================================
# 4. LECTURE ET ANALYSE PAR LOTS
# =====================================================

columns = [
    "scenario",
    "proto",
    "flows",
    "malicious_flows",
    "edge_class"
]

print("\nAnalyse du fichier en cours...\n")

for batch in parquet_file.iter_batches(
    batch_size=BATCH_SIZE,
    columns=columns
):

    for row in batch.to_pylist():

        scenario = row["scenario"]
        proto = row["proto"]
        edge_class = row["edge_class"]

        flows = int(row["flows"])
        malicious = float(row["malicious_flows"])

        benign = flows - malicious

        # Statistiques globales
        total_flows += flows
        total_malicious_flows += malicious
        total_benign_flows += benign

        # Statistiques par classe d'Edge
        class_stats[edge_class]["edges"] += 1
        class_stats[edge_class]["flows"] += flows
        class_stats[edge_class]["malicious_flows"] += malicious
        class_stats[edge_class]["benign_flows"] += benign

        # Statistiques par scénario
        scenario_stats[scenario]["edges"] += 1
        scenario_stats[scenario]["flows"] += flows
        scenario_stats[scenario]["malicious_flows"] += malicious

        # Statistiques par protocole
        protocol_stats[proto]["edges"] += 1
        protocol_stats[proto]["flows"] += flows
        protocol_stats[proto]["malicious_flows"] += malicious


# =====================================================
# 5. BILAN GLOBAL
# =====================================================

print("\n==============================================")
print("1. BILAN GLOBAL")
print("==============================================")

print(f"Total Edges          : {total_edges:,}")
print(f"Total Flows          : {total_flows:,.0f}")
print(f"Malicious Flows      : {total_malicious_flows:,.0f}")
print(f"Benign Flows         : {total_benign_flows:,.0f}")

if total_flows > 0:

    malicious_pct = (
        total_malicious_flows / total_flows
    ) * 100

    benign_pct = (
        total_benign_flows / total_flows
    ) * 100

    print(f"\nMalicious Flows (%) : {malicious_pct:.2f}%")
    print(f"Benign Flows (%)    : {benign_pct:.2f}%")


# =====================================================
# 6. COUVERTURE DU DATASET ORIGINAL
# =====================================================

print("\n==============================================")
print("2. COUVERTURE DU DATASET ORIGINAL")
print("==============================================")

coverage = (
    total_flows / TOTAL_RAW_FLOWS
) * 100

print(f"Flows representes : {total_flows:,.0f}")
print(f"Flows originaux   : {TOTAL_RAW_FLOWS:,}")
print(f"Couverture        : {coverage:.2f}%")


# =====================================================
# 7. REPARTITION PAR CLASSE D'EDGE
# =====================================================

print("\n==============================================")
print("3. REPARTITION PAR CLASSE D'EDGE")
print("==============================================")

for classification, stats in sorted(class_stats.items()):

    print(f"\nClasse : {classification}")

    print(f"Edges             : {stats['edges']:,}")
    print(f"Flows             : {stats['flows']:,.0f}")
    print(f"Malicious Flows   : {stats['malicious_flows']:,.0f}")
    print(f"Benign Flows      : {stats['benign_flows']:,.0f}")


# =====================================================
# 8. REPARTITION PAR SCENARIO
# =====================================================

print("\n==============================================")
print("4. REPARTITION PAR SCENARIO")
print("==============================================")

for scenario, stats in sorted(
    scenario_stats.items(),
    key=lambda item: item[1]["flows"],
    reverse=True
):

    print(f"\nScenario : {scenario}")
    print(f"Edges    : {stats['edges']:,}")
    print(f"Flows    : {stats['flows']:,.0f}")
    print(f"Malicious Flows : {stats['malicious_flows']:,.0f}")


# =====================================================
# 9. REPARTITION PAR PROTOCOLE
# =====================================================

print("\n==============================================")
print("5. REPARTITION PAR PROTOCOLE")
print("==============================================")

for protocol, stats in sorted(
    protocol_stats.items(),
    key=lambda item: item[1]["flows"],
    reverse=True
):

    print(f"\nProtocole : {protocol}")
    print(f"Edges     : {stats['edges']:,}")
    print(f"Flows     : {stats['flows']:,.0f}")
    print(f"Malicious Flows : {stats['malicious_flows']:,.0f}")


# =====================================================
# 10. VERIFICATION DE COHERENCE
# =====================================================

print("\n==============================================")
print("6. VERIFICATION DE COHERENCE")
print("==============================================")

print(
    "Total flows = malicious + benign :",
    abs(
        total_flows
        - total_malicious_flows
        - total_benign_flows
    ) < 0.001
)

print(
    "Nombre de classes detectees :",
    len(class_stats)
)

print("\n==============================================")
print("             AUDIT TERMINE")
print("==============================================")
