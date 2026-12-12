
import os
from pathlib import Path

from dotenv import load_dotenv
from pymongo import MongoClient
from pymongo.errors import PyMongoError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


def get_mongo_client():
    """Create and return a MongoDB client."""
    uri = os.getenv("MONGO_URI")
    if not uri:
        raise ValueError("MONGO_URI is missing from .env")

    return MongoClient(uri, serverSelectionTimeoutMS=5000)


def get_database(client=None):
    """Return the configured MongoDB database."""
    database_name = os.getenv("MONGO_DATABASE")
    if not database_name:
        raise ValueError("MONGO_DATABASE is missing from .env")

    client = client or get_mongo_client()
    return client[database_name]


def get_flows_collection(client=None):
    """Return the configured flows collection."""
    collection_name = os.getenv("MONGO_COLLECTION")
    if not collection_name:
        raise ValueError("MONGO_COLLECTION is missing from .env")

    database = get_database(client)
    return database[collection_name]


def test_connection():
    """Test MongoDB connectivity and inspect the flows collection."""
    client = None

    try:
        client = get_mongo_client()
        client.admin.command("ping")

        database = get_database(client)
        collection_name = os.getenv("MONGO_COLLECTION")
        collection_exists = collection_name in database.list_collection_names()

        result = {
            "connected": True,
            "database": database.name,
            "collection": collection_name,
            "collection_exists": collection_exists,
            "estimated_documents": None,
            "message": "MongoDB connection successful",
        }

        if collection_exists:
            result["estimated_documents"] = (
                database[collection_name].estimated_document_count()
            )

        return result

    except (PyMongoError, ValueError) as error:
        return {
            "connected": False,
            "message": str(error),
        }

    finally:
        if client is not None:
            client.close()
