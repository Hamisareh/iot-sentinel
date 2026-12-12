
from services.mongo_service import test_connection as test_mongo
from services.neo4j_service import test_connection as test_neo4j
from services.redis_service import test_connection as test_redis


def display_result(name, result):
    status = "CONNECTED" if result.get("connected") else "FAILED"

    print(f"\n--- {name}: {status} ---")

    for key, value in result.items():
        print(f"{key}: {value}")


if __name__ == "__main__":
    print("====================================")
    print("       IoT SENTINEL - DB TEST")
    print("====================================")

    display_result("MongoDB", test_mongo())
    display_result("Neo4j", test_neo4j())
    display_result("Redis", test_redis())

    print("\n====================================")
    print("             TEST FINISHED")
    print("====================================")
