import shutil
import time
from pathlib import Path
import duckdb

FULL = Path(r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\full_dataset")#D:\IoT-23-Dataset\processed\full_dataset
OUT = Path(r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\export")#D:\IoT-23-Dataset\processed\export
TMP = Path(r"C:\Users\sarah\Downloads\IoT-23-Dataset\duckdb_temp")#D:\IoT-23-Dataset\duckdb_temp
MAX_EDGES = 2_000_000
MIN_FREE_GB = 60        # refuse to start below this
RESERVE_GB = 20         # always keep this much free: DuckDB temp files are capped below it

OUT.mkdir(parents=True, exist_ok=True)
TMP.mkdir(parents=True, exist_ok=True)

free_gb = shutil.disk_usage(OUT.anchor).free / 1024**3
print(f"Free space on {OUT.anchor}: {free_gb:.0f} GB")
if free_gb < MIN_FREE_GB:
    raise SystemExit(f"Not enough free space: need at least {MIN_FREE_GB} GB.")
temp_cap_gb = int(free_gb - RESERVE_GB)   # DuckDB stops cleanly instead of filling the disk
print(f"DuckDB temp files capped at {temp_cap_gb} GiB")

# never mix results from different runs
for name in ["quality_checks.csv", "minute_stats.parquet", "edges.parquet", "ip_stats.parquet", "_SUCCESS"]:
    (OUT / name).unlink(missing_ok=True)

pat = (FULL / "**" / "*.parquet").as_posix()

con = duckdb.connect(str(OUT / "agg.duckdb"))
con.execute("SET memory_limit = '6GB'")
con.execute("SET threads = 2")
con.execute("SET preserve_insertion_order = false")
con.execute(f"SET temp_directory = '{TMP.as_posix()}'")
con.execute(f"PRAGMA max_temp_directory_size = '{temp_cap_gb}GiB'")

t0 = time.time()

# ---------------------------------------------------------------- step 0: sanity checks (light)
print("Step 0/4: sanity checks on byte and packet fields...")
checks = con.execute(f"""
SELECT COUNT(*) AS total_rows,
       SUM(CASE WHEN orig_ip_bytes > 65535 * orig_pkts THEN 1 ELSE 0 END) AS orig_ip_bytes_above_65535_per_packet,
       SUM(CASE WHEN resp_ip_bytes > 65535 * resp_pkts THEN 1 ELSE 0 END) AS resp_ip_bytes_above_65535_per_packet,
       SUM(CASE WHEN orig_bytes > orig_ip_bytes THEN 1 ELSE 0 END) AS orig_bytes_above_orig_ip_bytes,
       SUM(CASE WHEN resp_bytes > resp_ip_bytes THEN 1 ELSE 0 END) AS resp_bytes_above_resp_ip_bytes,
       MAX(orig_ip_bytes) AS max_orig_ip_bytes,
       MAX(resp_ip_bytes) AS max_resp_ip_bytes,
       MAX(orig_pkts) AS max_orig_pkts
FROM read_parquet('{pat}')
""").fetchdf()
checks.to_csv(OUT / "quality_checks.csv", index=False)
print(checks.T.to_string(header=False))
print(f"  done ({time.time() - t0:.0f}s)")

# ---------------------------------------------------------------- step 1: time counters (light)
print("Step 1/4: per-minute counters (Redis)...")
con.execute(f"""
COPY (
  SELECT scenario,
         date_trunc('minute', ts) AS minute,
         COUNT(*) AS flows,
         SUM(CASE WHEN label_normalized = 'malicious' THEN 1 ELSE 0 END) AS malicious_flows,
         CAST(COALESCE(SUM(orig_ip_bytes), 0) AS BIGINT) AS orig_ip_bytes,
         COUNT(DISTINCT "id.orig_h") AS active_sources
  FROM read_parquet('{pat}')
  GROUP BY scenario, date_trunc('minute', ts)
  ORDER BY scenario, minute
) TO '{(OUT / "minute_stats.parquet").as_posix()}' (FORMAT PARQUET)
""")
print(f"  done ({time.time() - t0:.0f}s)")

# ---------------------------------------------------------------- step 2: all edges (heavy)
print("Step 2/4: aggregating ALL edges from the full dataset (can take 10-40 min)...")
con.execute(f"""
CREATE OR REPLACE TABLE edges_all AS
SELECT scenario,
       "id.orig_h" AS src_ip,
       "id.resp_h" AS dst_ip,
       proto,
       COUNT(*) AS flows,
       SUM(CASE WHEN label_normalized = 'malicious' THEN 1 ELSE 0 END) AS malicious_flows,
       CAST(COALESCE(SUM(orig_ip_bytes), 0) AS BIGINT) AS orig_ip_bytes,
       CAST(COALESCE(SUM(resp_ip_bytes), 0) AS BIGINT) AS resp_ip_bytes,
       MIN(ts) AS first_seen,
       MAX(ts) AS last_seen
FROM read_parquet('{pat}')
GROUP BY scenario, "id.orig_h", "id.resp_h", proto
""")
n_edges = con.execute("SELECT COUNT(*) FROM edges_all").fetchone()[0]
print(f"  distinct edges: {n_edges:,}  ({time.time() - t0:.0f}s)")

# ---------------------------------------------------------------- step 3: export top edges
print(f"Step 3/4: exporting top {MAX_EDGES:,} edges by flows...")
con.execute(f"""
COPY (SELECT * FROM edges_all ORDER BY flows DESC LIMIT {MAX_EDGES})
TO '{(OUT / "edges.parquet").as_posix()}' (FORMAT PARQUET)
""")

# ---------------------------------------------------------------- step 4: per-IP stats
print("Step 4/4: per-IP statistics (from ALL edges)...")
con.execute(f"""
COPY (
  SELECT scenario, src_ip,
         SUM(flows) AS flows,
         SUM(malicious_flows) AS malicious_flows,
         COUNT(DISTINCT dst_ip) AS distinct_dst_ips,
         SUM(orig_ip_bytes) AS orig_ip_bytes
  FROM edges_all
  GROUP BY scenario, src_ip
) TO '{(OUT / "ip_stats.parquet").as_posix()}' (FORMAT PARQUET)
""")

exported = min(n_edges, MAX_EDGES)
print(f"\nDone in {time.time() - t0:.0f}s")
print(f"Edges: {n_edges:,} total | {exported:,} exported ({100 * exported / n_edges:.1f} %)")
for f in ["minute_stats.parquet", "edges.parquet", "ip_stats.parquet"]:
    print(f"{f}: {(OUT / f).stat().st_size / 1024**2:.1f} MB")
con.close()
(OUT / "_SUCCESS").write_text("all steps finished\n")
print("_SUCCESS written. agg.duckdb (intermediate table) can be deleted once the exports are verified.")
