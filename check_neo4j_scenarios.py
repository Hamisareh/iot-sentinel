
import os
from pathlib import Path

from dotenv import load_dotenv
from neo4j import GraphDatabase

load_dotenv(Path.cwd() / ".env")

URI = os.getenv("NEO4J_URI", "bolt://localhost:7474")
USER = os.getenv("NEO4J_USER", "neo4j")
PASSWORD = os.getenv("NEO4J_PASSWORD", "password123")

driver = GraphDatabase.driver(URI, auth=(USER, PASSWORD))

try:
    driver.verify_connectivity()

    with driver.session() as session:
        print("\n========== NEO4J SCENARIOS ==========")

        nodes = session.run("""
            MATCH (h:Host)
            RETURN h.scenario AS scenario, count(h) AS hosts
            ORDER BY scenario
        """)

        print("\nScenario | Hosts")
        for row in nodes:
            print(row["scenario"], "|", row["hosts"])

        edges = session.run("""
            MATCH (a:Host)-[r:COMMUNICATES_WITH]->(b:Host)
            RETURN a.scenario AS scenario,
                   count(r) AS edges,
                   sum(r.flows) AS flows
            ORDER BY scenario
        """)

        print("\nScenario | Edges | Flows")
        for row in edges:
            print(
                row["scenario"],
                "|", row["edges"],
                "|", row["flows"]
            )

    print("\nNeo4j connection: OK")

finally:
    driver.close()
