from pathlib import Path
import duckdb

OUT = Path(r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\export")#D:\IoT-23-Dataset\processed\export
PER_CLASS = 1_000_000

con = duckdb.connect(str(OUT / "agg.duckdb"), read_only=True)
con.execute("SET memory_limit = '4GB'")
con.execute("SET threads = 2")

print("Edge classes in the full aggregation:")
print(con.execute("""
    SELECT SUM(CASE WHEN malicious_flows = 0 THEN 1 ELSE 0 END) AS benign_only_edges,
           SUM(CASE WHEN malicious_flows = 0 THEN flows ELSE 0 END) AS benign_only_flows,
           SUM(CASE WHEN malicious_flows > 0 THEN 1 ELSE 0 END) AS edges_with_malicious,
           SUM(CASE WHEN malicious_flows > 0 THEN flows ELSE 0 END) AS flows_on_those_edges
    FROM edges_all""").fetchdf().T)

target = (OUT / "edges_balanced.parquet").as_posix()
con.execute(f"""
COPY (
  SELECT *, 'malicious' AS edge_class FROM (
      SELECT * FROM edges_all WHERE malicious_flows > 0 ORDER BY flows DESC LIMIT {PER_CLASS})
  UNION ALL
  SELECT *, 'benign' AS edge_class FROM (
      SELECT * FROM edges_all WHERE malicious_flows = 0 ORDER BY flows DESC LIMIT {PER_CLASS})
) TO '{target}' (FORMAT PARQUET)
""")

print("\nExported file:")
print(con.execute(f"""
    SELECT edge_class, COUNT(*) AS edges, MIN(flows) AS min_flows, MAX(flows) AS max_flows,
           SUM(flows) AS flows_covered
    FROM read_parquet('{target}') GROUP BY edge_class""").fetchdf())
print("size MB:", round(Path(target).stat().st_size / 1024**2, 1))
con.close()
