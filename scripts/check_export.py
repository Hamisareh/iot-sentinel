import duckdb
OUT = r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\export"#D:\IoT-23-Dataset\processed\export

con = duckdb.connect(OUT + r"\agg.duckdb", read_only=True)
print(con.execute("""
    SELECT COUNT(*) AS edges,
           SUM(flows) AS total_flows,
           SUM(CASE WHEN flows = 1 THEN 1 ELSE 0 END) AS single_flow_edges
    FROM edges_all""").fetchdf().T)

print(duckdb.sql(f"""
    SELECT COUNT(*) AS edges, MIN(flows) AS min_flows, MAX(flows) AS max_flows,
           SUM(flows) AS flows_covered, SUM(malicious_flows) AS malicious_covered
    FROM read_parquet('{OUT}/edges.parquet')""").df().T)