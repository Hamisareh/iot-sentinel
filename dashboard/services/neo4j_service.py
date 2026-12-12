
import os
from pathlib import Path

from dotenv import load_dotenv
from neo4j import GraphDatabase
from neo4j.exceptions import Neo4jError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


def get_neo4j_driver():
    """Create and return a Neo4j driver."""
    uri = os.getenv("NEO4J_URI")
    username = os.getenv("NEO4J_USER")
    password = os.getenv("NEO4J_PASSWORD")

    if not uri or not username or not password:
        raise ValueError(
            "NEO4J_URI, NEO4J_USER and NEO4J_PASSWORD must be set in .env"
        )

    return GraphDatabase.driver(uri, auth=(username, password))


def test_connection():
    """Test Neo4j connectivity and execute a small query."""
    driver = None

    try:
        driver = get_neo4j_driver()
        driver.verify_connectivity()

        database_name = os.getenv("NEO4J_DATABASE", "neo4j")

        with driver.session(database=database_name) as session:
            record = session.run(
                "MATCH (n) RETURN count(n) AS node_count"
            ).single()

            node_count = record["node_count"]

        return {
            "connected": True,
            "database": database_name,
            "node_count": node_count,
            "message": "Neo4j connection successful",
        }

    except (Neo4jError, ValueError, OSError) as error:
        return {
            "connected": False,
            "message": str(error),
        }

    finally:
        if driver is not None:
            driver.close()
