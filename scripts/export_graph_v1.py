"""
Builds the Neo4j dataset ("graph v1") from the intermediate table edges_all (agg.duckdb) and ip_stats.parquet.

Finding behind the design: the 283 M edges come from only ~20 "hub" devices that scan hundreds of millions of
distinct destinations (89.6 % of edges carry a single flow). Loading them all would give 20 giant stars and no
analysable structure. The dataset therefore keeps:
  - non_hub  : ALL edges of devices that contact fewer than HUB_MIN_DST distinct destinations
               (normal communication graph, incl. ~53k low-malicious devices)
  - repeated : edges of hub devices with at least MIN_REPEATED flows
  - mixed    : edges of hub devices that carry both benign and malicious flows
  - sample   : a deterministic ~0.1 % sample of the remaining hub edges (scan footprint)
The true size of each hub (distinct_dst_ips, flows) stays available as node properties, computed on the full data.

Outputs (in OUT): graph_edges.parquet, graph_nodes.parquet
Usage:  python scripts/export_graph_v1.py      (agg.duckdb and ip_stats.parquet must exist)
"""
from pathlib import Path
import duckdb

OUT = Path(r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\export")
HUB_MIN_DST = 100_000     # a device contacting at least this many distinct destinations is a hub
MIN_REPEATED = 6          # hub edges with at least this many flows are always kept
SAMPLE_PER_1000 = 1       # deterministic share (per mille) of the other hub edges that is kept

ip_stats = (OUT / "ip_stats.parquet").as_posix()
edges_out = (OUT / "graph_edges.parquet").as_posix()
nodes_out = (OUT / "graph_nodes.parquet").as_posix()

con = duckdb.connect(str(OUT / "agg.duckdb"), read_only=True)
con.execute("SET memory_limit = '4GB'")
con.execute("SET threads = 2")

print("Hub devices (distinct destinations >= %s):" % f"{HUB_MIN_DST:,}")
print(con.execute(f"""
    SELECT scenario, src_ip, flows, distinct_dst_ips
    FROM read_parquet('{ip_stats}') WHERE distinct_dst_ips >= {HUB_MIN_DST}
    ORDER BY distinct_dst_ips DESC""").fetchdf().to_string(index=False))

print("\nSelecting edges (one pass over 283 M edges)...")
con.execute(f"""
COPY (
  WITH hubs AS (
    SELECT scenario, src_ip FROM read_parquet('{ip_stats}') WHERE distinct_dst_ips >= {HUB_MIN_DST}
  ),
  sel AS (
    SELECT e.*,
           CASE
             WHEN h.src_ip IS NULL THEN 'non_hub'
             WHEN e.flows >= {MIN_REPEATED} THEN 'repeated'
             WHEN e.malicious_flows > 0 AND e.malicious_flows < e.flows THEN 'mixed'
             WHEN hash(e.dst_ip || e.src_ip) % 1000 < {SAMPLE_PER_1000} THEN 'sample'
           END AS selection_reason
    FROM edges_all e
    LEFT JOIN hubs h ON e.scenario = h.scenario AND e.src_ip = h.src_ip
  )
  SELECT scenario, src_ip, dst_ip, proto, flows, malicious_flows, orig_ip_bytes, resp_ip_bytes,
         first_seen, last_seen,
         CASE WHEN malicious_flows = 0 THEN 'benign'
              WHEN malicious_flows = flows THEN 'malicious'
              ELSE 'mixed' END AS edge_class,
         selection_reason
  FROM sel
  WHERE selection_reason IS NOT NULL
) TO '{edges_out}' (FORMAT PARQUET)
""")

print("Building nodes...")
con.execute(f"""
COPY (
  WITH ends AS (
    SELECT scenario, src_ip AS ip FROM read_parquet('{edges_out}')
    UNION
    SELECT scenario, dst_ip AS ip FROM read_parquet('{edges_out}')
  )
  SELECT n.scenario, n.ip,
         s.flows, s.malicious_flows, s.distinct_dst_ips, s.orig_ip_bytes,
         (s.src_ip IS NOT NULL) AS is_source,
         COALESCE(s.distinct_dst_ips >= {HUB_MIN_DST}, false) AS is_hub
  FROM ends n
  LEFT JOIN read_parquet('{ip_stats}') s ON n.scenario = s.scenario AND n.ip = s.src_ip
) TO '{nodes_out}' (FORMAT PARQUET)
""")

print("\nEdges by selection reason and class:")
print(con.execute(f"""
    SELECT selection_reason, edge_class, COUNT(*) AS edges, SUM(flows) AS flows
    FROM read_parquet('{edges_out}') GROUP BY ALL ORDER BY 1, 2""").fetchdf().to_string(index=False))

print("\nTotals:")
print(con.execute(f"""
    SELECT (SELECT COUNT(*) FROM read_parquet('{edges_out}')) AS edges,
           (SELECT COUNT(*) FROM read_parquet('{nodes_out}')) AS nodes,
           (SELECT COUNT(*) FROM read_parquet('{nodes_out}') WHERE is_hub) AS hubs""").fetchdf().to_string(index=False))
for p in (edges_out, nodes_out):
    print(Path(p).name, round(Path(p).stat().st_size / 1024**2, 1), "MB")
con.close()
