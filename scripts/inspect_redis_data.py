
from pathlib import Path
import pyarrow.parquet as pq

BASE_DIR = Path(
    r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\export"
)

FILES = [
    "minute_stats.parquet",
    "ip_stats.parquet",
]

for filename in FILES:
    path = BASE_DIR / filename

    print("\n" + "=" * 65)
    print(f"FILE: {filename}")
    print("=" * 65)

    if not path.exists():
        print("ERROR: File not found")
        continue

    parquet_file = pq.ParquetFile(path)

    print(f"Rows: {parquet_file.metadata.num_rows:,}")
    print(f"Row groups: {parquet_file.num_row_groups}")
    print("\nSCHEMA:")
    print(parquet_file.schema)

    print("\nFIRST 5 ROWS:")
    table = pq.read_table(path)
    print(table.slice(0, 5).to_pandas().to_string(index=False))
