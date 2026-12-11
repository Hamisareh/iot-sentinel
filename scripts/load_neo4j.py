import os
import sys
import time
from pathlib import Path

import pyarrow.parquet as pq
from neo4j import GraphDatabase

ROOT = Path(__file__).resolve().parent.parent
EXPORT = Path(os.getenv("EXPORT_DIR", ROOT / "data" / "export"))
URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
AUTH = (os.getenv("NEO4J_USER", "neo4j"), os.getenv("NEO4J_PASSWORD", "password123"))
BATCH = int(os.getenv("BATCH_SIZE", "10000"))

NODES = EXPORT / "graph_nodes.parquet"
EDGES = EXPORT / "graph_edges.parquet"
for f in (NODES, EDGES):
    if not f.exists():
        raise SystemExit(f"Missing file: {f}\nCopy graph_nodes.parquet and graph_edges.parquet into data/export/")


def to_int(v):
    return None if v is None else int(round(v))


def to_dt(v):
    if v is None:
        return None
    return v.to_pydatetime(warn=False) if hasattr(v, "to_pydatetime") else v


def node_row(r):
    return {
        "key": f"{r['scenario']}|{r['ip']}",
        "scenario": r["scenario"],
        "ip": r["ip"],
        "flows": to_int(r.get("flows")),
        "malicious_flows": to_int(r.get("malicious_flows")),
        "distinct_dst_ips": to_int(r.get("distinct_dst_ips")),
        "orig_ip_bytes": to_int(r.get("orig_ip_bytes")),
        "is_source": bool(r.get("is_source")),
        "is_hub": bool(r.get("is_hub")),
    }


def edge_row(r):
    return {
        "src": f"{r['scenario']}|{r['src_ip']}",
        "dst": f"{r['scenario']}|{r['dst_ip']}",
        "proto": r["proto"],
        "flows": to_int(r["flows"]),
        "malicious_flows": to_int(r["malicious_flows"]),
        "orig_ip_bytes": to_int(r["orig_ip_bytes"]),
        "resp_ip_bytes": to_int(r["resp_ip_bytes"]),
        "first_seen": to_dt(r["first_seen"]),
        "last_seen": to_dt(r["last_seen"]),
        "edge_class": r["edge_class"],
        "reason": r["selection_reason"],
    }


Q_NODES = "UNWIND $rows AS r CREATE (h:Host) SET h = r"
Q_EDGES = """
UNWIND $rows AS r
MATCH (a:Host {key: r.src})
MATCH (b:Host {key: r.dst})
CREATE (a)-[:COMMUNICATES_WITH {
    proto: r.proto, flows: r.flows, malicious_flows: r.malicious_flows,
    orig_ip_bytes: r.orig_ip_bytes, resp_ip_bytes: r.resp_ip_bytes,
    first_seen: r.first_seen, last_seen: r.last_seen,
    edge_class: r.edge_class, selection_reason: r.reason}]->(b)
"""


def load(session, parquet_file, builder, query, label):
    pf = pq.ParquetFile(parquet_file)
    total = pf.metadata.num_rows
    done, t0 = 0, time.time()
    for batch in pf.iter_batches(batch_size=BATCH):
        rows = [builder(r) for r in batch.to_pylist()]
        session.execute_write(lambda tx: tx.run(query, rows=rows).consume())
        done += len(rows)
        print(f"  {label}: {done:,} / {total:,}  ({time.time() - t0:.0f}s)")
    return total


driver = GraphDatabase.driver(URI, auth=AUTH)
for attempt in range(30):                       # Neo4j needs ~30-60 s to start after "docker compose up"
    try:
        driver.verify_connectivity()
        break
    except Exception as exc:
        print(f"Waiting for Neo4j ({attempt + 1}/30): {type(exc).__name__}")
        time.sleep(5)
else:
    raise SystemExit("Neo4j is not reachable. Check:  docker compose ps")

with driver.session() as session:
    existing = session.run("MATCH (h:Host) RETURN count(h) AS c").single()["c"]
    if existing and "--reset" not in sys.argv:
        raise SystemExit(f"The graph already contains {existing:,} Host nodes.\n"
                         "Re-run with --reset to delete it and load again.")
    if existing:
        print("Deleting the existing graph...")
        while session.run("MATCH (n:Host) WITH n LIMIT 10000 DETACH DELETE n RETURN count(*) AS c").single()["c"]:
            pass

    session.run("CREATE CONSTRAINT host_key IF NOT EXISTS FOR (h:Host) REQUIRE h.key IS UNIQUE").consume()
    session.run("CREATE INDEX host_ip IF NOT EXISTS FOR (h:Host) ON (h.ip)").consume()

    t_start = time.time()
    print("Loading nodes...")
    n_nodes = load(session, NODES, node_row, Q_NODES, "nodes")
    print("Loading relationships...")
    n_edges = load(session, EDGES, edge_row, Q_EDGES, "edges")

    print("\n=== Verification ===")
    db_nodes = session.run("MATCH (h:Host) RETURN count(h) AS c").single()["c"]
    db_edges = session.run("MATCH ()-[r:COMMUNICATES_WITH]->() RETURN count(r) AS c").single()["c"]
    print(f"Nodes         : Parquet {n_nodes:,} | Neo4j {db_nodes:,} | {'OK' if n_nodes == db_nodes else 'MISMATCH'}")
    print(f"Relationships : Parquet {n_edges:,} | Neo4j {db_edges:,} | {'OK' if n_edges == db_edges else 'MISMATCH'}")
    print("\nRelationships by class:")
    for rec in session.run("MATCH ()-[r:COMMUNICATES_WITH]->() "
                           "RETURN r.edge_class AS edge_class, count(*) AS edges, sum(r.flows) AS flows "
                           "ORDER BY edges DESC"):
        print(f"  {rec['edge_class']:<10} edges={rec['edges']:>9,}  flows={rec['flows']:>12,}")
    hubs = session.run("MATCH (h:Host) WHERE h.is_hub RETURN count(h) AS c").single()["c"]
    print(f"\nHub devices: {hubs}  (expected 12)")
    print(f"Total time: {time.time() - t_start:.0f}s")
driver.close()