
import os
from pathlib import Path

import pyarrow.parquet as pq
import redis
from dotenv import load_dotenv


# ============================================================
# CONFIGURATION
# ============================================================

load_dotenv()

BASE_DIR = Path(
    r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\export"
)

MINUTE_FILE = BASE_DIR / "minute_stats.parquet"
IP_FILE = BASE_DIR / "ip_stats.parquet"

REDIS_URL = os.getenv(
    "REDIS_URL",
    "redis://localhost:6379/0"
)

PREFIX = "iot:v1"

BATCH_SIZE = 500


# ============================================================
# REDIS CONNECTION
# ============================================================

def connect_redis():
    client = redis.Redis.from_url(
        REDIS_URL,
        decode_responses=True
    )

    client.ping()
    print("Redis connection successful.")

    return client


# ============================================================
# HELPERS
# ============================================================

def clean_value(value):
    if value is None:
        return None

    if hasattr(value, "isoformat"):
        return value.isoformat()

    return str(value)


def execute_pipeline(pipe, count):
    if count >= BATCH_SIZE:
        pipe.execute()
        return 0

    return count


# ============================================================
# LOAD MINUTE STATISTICS
# ============================================================

def load_minute_stats(client):

    print("\nLoading minute statistics...")

    if not MINUTE_FILE.exists():
        raise FileNotFoundError(MINUTE_FILE)

    parquet = pq.ParquetFile(MINUTE_FILE)

    pipe = client.pipeline(transaction=False)

    loaded = 0
    commands = 0

    for batch in parquet.iter_batches(batch_size=BATCH_SIZE):

        for row in batch.to_pylist():

            scenario = row["scenario"]
            minute = row["minute"]

            if minute is None:
                raise ValueError("Missing minute timestamp.")

            timestamp = int(minute.timestamp())

            key = (
                f"{PREFIX}:minute:"
                f"{scenario}:{timestamp}"
            )

            mapping = {
                "scenario": scenario,
                "minute": minute.isoformat(),
                "flows": clean_value(row["flows"]),
                "malicious_flows": clean_value(
                    row["malicious_flows"]
                ),
                "orig_ip_bytes": clean_value(
                    row["orig_ip_bytes"]
                ),
                "active_sources": clean_value(
                    row["active_sources"]
                ),
            }

            mapping = {
                k: v for k, v in mapping.items()
                if v is not None
            }

            pipe.hset(key, mapping=mapping)

            index_key = (
                f"{PREFIX}:index:minutes:{scenario}"
            )

            pipe.zadd(
                index_key,
                {key: timestamp}
            )

            commands += 2
            loaded += 1

            if commands >= BATCH_SIZE:
                pipe.execute()
                commands = 0

        print(f"Minute rows processed: {loaded:,}")

    if commands:
        pipe.execute()

    print(f"Minute statistics loaded: {loaded:,}")

    return loaded


# ============================================================
# LOAD IP STATISTICS
# ============================================================

def load_ip_stats(client):

    print("\nLoading IP statistics...")

    if not IP_FILE.exists():
        raise FileNotFoundError(IP_FILE)

    parquet = pq.ParquetFile(IP_FILE)

    pipe = client.pipeline(transaction=False)

    loaded = 0
    commands = 0

    for batch in parquet.iter_batches(batch_size=BATCH_SIZE):

        for row in batch.to_pylist():

            scenario = row["scenario"]
            src_ip = row["src_ip"]

            key = (
                f"{PREFIX}:ip:"
                f"{scenario}:{src_ip}"
            )

            mapping = {
                "scenario": scenario,
                "src_ip": src_ip,
                "flows": clean_value(row["flows"]),
                "malicious_flows": clean_value(
                    row["malicious_flows"]
                ),
                "distinct_dst_ips": clean_value(
                    row["distinct_dst_ips"]
                ),
                "orig_ip_bytes": clean_value(
                    row["orig_ip_bytes"]
                ),
            }

            mapping = {
                k: v for k, v in mapping.items()
                if v is not None
            }

            pipe.hset(key, mapping=mapping)

            index_key = (
                f"{PREFIX}:index:ips:{scenario}"
            )

            flows = row["flows"] or 0

            pipe.zadd(
                index_key,
                {key: float(flows)}
            )

            commands += 2
            loaded += 1

            if commands >= BATCH_SIZE:
                pipe.execute()
                commands = 0

        print(f"IP rows processed: {loaded:,}")

    if commands:
        pipe.execute()

    print(f"IP statistics loaded: {loaded:,}")

    return loaded


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 60)
    print("          IOT SENTINEL - REDIS DATA LOADER")
    print("=" * 60)

    client = connect_redis()

    minute_count = load_minute_stats(client)
    ip_count = load_ip_stats(client)

    print("\n" + "=" * 60)
    print("                 LOADING COMPLETED")
    print("=" * 60)

    print(f"Minute statistics : {minute_count:,}")
    print(f"IP statistics     : {ip_count:,}")

    print("\nRedis memory information:")

    memory = client.info("memory")

    print(
        "Used memory:",
        round(memory["used_memory"] / (1024 * 1024), 2),
        "MB"
    )

    print("\nRedis database information:")

    print(client.info("keyspace"))


if __name__ == "__main__":
    main()
