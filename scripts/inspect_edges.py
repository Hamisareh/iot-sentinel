
from pathlib import Path
import pyarrow.parquet as pq

# Chemin du fichier edges_balanced.parquet
EDGES_PATH = Path(
    r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\export\edges_balanced.parquet"
)

# 1. Vérifier que le fichier existe
if not EDGES_PATH.exists():
    raise FileNotFoundError(
        f"Fichier introuvable : {EDGES_PATH}"
    )

# 2. Ouvrir le fichier Parquet
parquet_file = pq.ParquetFile(EDGES_PATH)

# 3. Afficher le schéma
print("\n========== SCHEMA ==========")
print(parquet_file.schema)

# 4. Afficher le nombre total de lignes
print("\n========== NOMBRE DE LIGNES ==========")
print(parquet_file.metadata.num_rows)

# 5. Lire uniquement les 5 premières lignes
print("\n========== PREMIERES LIGNES ==========")

batches = parquet_file.iter_batches(batch_size=5)

try:
    table = next(batches).to_pandas()
    print(table.to_string(index=False))

    # 6. Afficher les types des colonnes
    print("\n========== TYPES DES COLONNES ==========")

    for name, dtype in zip(
        table.columns,
        table.dtypes
    ):
        print(f"{name}: {dtype}")

except StopIteration:
    print("Le fichier Parquet est vide.")
