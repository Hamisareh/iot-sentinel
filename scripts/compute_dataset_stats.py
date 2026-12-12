# scripts/compute_dataset_stats.py
import json
from pathlib import Path
import duckdb

FULL = Path(r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\full_dataset")
OUT = Path(r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\export\dataset_stats.json")
pat = (FULL / "**" / "*.parquet").as_posix()

con = duckdb.connect()
con.execute("SET memory_limit = '6GB'")
con.execute("SET threads = 2")

row = con.execute(f"""
    SELECT
        COUNT(*) AS total_flows,
        SUM(CASE WHEN label_normalized = 'malicious' THEN 1 ELSE 0 END) AS malicious_flows,
        SUM(CASE WHEN label_normalized = 'benign'    THEN 1 ELSE 0 END) AS benign_flows,
        COUNT(DISTINCT scenario) AS scenarios
    FROM read_parquet('{pat}')
""").fetchone()

stats = {
    "total_flows": row[0],
    "malicious_flows": row[1],
    "benign_flows": row[2],
    "scenarios": row[3],
}
OUT.write_text(json.dumps(stats, indent=2))
print(stats)