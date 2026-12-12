
import os
from pathlib import Path

import pyarrow.parquet as pq
import redis


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = Path(
    r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\export"
)

MINUTE_FILE = BASE_DIR / "minute_stats.parquet"

REDIS_URL = os.getenv(
    "REDIS_URL",
    "redis://localhost:6379/0"
)

PREFIX = "iot:v1"
BATCH_SIZE = 500


# ============================================================
# CONNECTION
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
# PUBLISH HISTORICAL MINUTE EVENTS
# ============================================================

def publish_minute_events(client):

    if not MINUTE_FILE.exists():
        raise FileNotFoundError(MINUTE_FILE)

    print("\nReading minute statistics...")

    table = pq.read_table(MINUTE_FILE)
    df = table.to_pandas()

    # Chronological order inside each scenario
    df = df.sort_values(
        ["scenario", "minute"]
    )

    total_published = 0
    total_skipped = 0

    for scenario, group in df.groupby("scenario"):

        stream_key = (
            f"{PREFIX}:stream:minutes:{scenario}"
        )

        print(f"\nScenario: {scenario}")

        # Resume safely if the script is restarted
        last_entry = client.xrevrange(
            stream_key,
            count=1
        )

        if last_entry:
            last_ms, last_seq = map(
                int,
                last_entry[0][0].split("-")
            )
            last_id = (last_ms, last_seq)
        else:
            last_id = None

        pipe = client.pipeline(transaction=False)

        pending = 0
        published = 0
        skipped = 0

        for row in group.itertuples(index=False):

            timestamp = row.minute

            if timestamp is None:
                continue

            timestamp_ms = int(
                timestamp.timestamp() * 1000
            )

            # Deterministic Stream ID
            stream_id = f"{timestamp_ms}-0"

            current_id = (timestamp_ms, 0)

            # Avoid duplicate entries on reruns
            if last_id is not None and current_id <= last_id:
                skipped += 1
                continue

            fields = {
                "scenario": str(row.scenario),
                "minute": timestamp.isoformat(),
                "flows": str(row.flows),
                "malicious_flows": str(
                    row.malicious_flows
                ),
                "orig_ip_bytes": str(
                    row.orig_ip_bytes
                ),
                "active_sources": str(
                    row.active_sources
                ),
            }

            pipe.xadd(
                stream_key,
                fields,
                id=stream_id
            )

            pending += 1
            published += 1

            if pending >= BATCH_SIZE:
                pipe.execute()
                pending = 0

        if pending:
            pipe.execute()

        total_published += published
        total_skipped += skipped

        print(f"Published: {published:,}")
        print(f"Already present: {skipped:,}")

    return total_published, total_skipped


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 60)
    print("     IOT SENTINEL - REDIS STREAM PRODUCER")
    print("=" * 60)

    client = connect_redis()

    published, skipped = publish_minute_events(client)

    print("\n" + "=" * 60)
    print("              STREAM PUBLISHING FINISHED")
    print("=" * 60)

    print(f"New events published : {published:,}")
    print(f"Existing events skipped: {skipped:,}")

    print("\nStream keys:")

    for key in client.scan_iter(
        match=f"{PREFIX}:stream:minutes:*"
    ):
        print(
            f"{key} | entries={client.xlen(key):,}"
        )


if __name__ == "__main__":
    main()
