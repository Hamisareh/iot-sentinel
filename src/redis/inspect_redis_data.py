
from pathlib import Path
import os

from dotenv import load_dotenv
import pyarrow.parquet as pq

PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")

EXPORT_DIR = Path(
    os.getenv("EXPORT_DIR", str(PROJECT_ROOT / "data" / "export"))
)

FILES = {
    "Minute statistics": EXPORT_DIR / "minute_stats.parquet",
    "IP statistics": EXPORT_DIR / "ip_stats.parquet",
}


def inspect_file(name, path):
    print("\n" + "=" * 60)
    print(name.upper())
    print("=" * 60)

    if not path.exists():
        print("FILE NOT FOUND:", path)
        return

    parquet = pq.ParquetFile(path)

    print("Path:", path)
    print("Rows:", f"{parquet.metadata.num_rows:,}")
    print("Row groups:", parquet.num_row_groups)

    print("\nSchema:")
    print(parquet.schema)

    print("\nColumns:")
    print(parquet.schema_arrow.names)

    print("\nFirst 5 rows:")

    table = parquet.read_row_group(0)
    print(table.slice(0, 5).to_pandas().to_string(index=False))


def main():
    print("=" * 60)
    print("       IOT SENTINEL - REDIS SOURCE INSPECTION")
    print("=" * 60)

    for name, path in FILES.items():
        inspect_file(name, path)


if __name__ == "__main__":
    main()
