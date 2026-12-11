
import os
from dotenv import load_dotenv
import redis

load_dotenv()

REDIS_URL = os.getenv(
    "REDIS_URL",
    "redis://localhost:6379/0"
)

PREFIX = "iot:v1"


def main():

    client = redis.Redis.from_url(
        REDIS_URL,
        decode_responses=True
    )

    client.ping()

    print("=" * 60)
    print("       IOT SENTINEL - REDIS DATA VALIDATION")
    print("=" * 60)

    # --------------------------------------------------
    # 1. COUNT HASHES
    # --------------------------------------------------

    minute_keys = list(
        client.scan_iter(match=f"{PREFIX}:minute:*")
    )

    ip_keys = list(
        client.scan_iter(match=f"{PREFIX}:ip:*")
    )

    minute_indexes = list(
        client.scan_iter(
            match=f"{PREFIX}:index:minutes:*"
        )
    )

    ip_indexes = list(
        client.scan_iter(
            match=f"{PREFIX}:index:ips:*"
        )
    )

    print("\n1. KEY COUNTS")

    print(f"Minute hashes : {len(minute_keys):,}")
    print(f"IP hashes     : {len(ip_keys):,}")
    print(f"Minute indexes: {len(minute_indexes):,}")
    print(f"IP indexes    : {len(ip_indexes):,}")

    # --------------------------------------------------
    # 2. VERIFY INDEX CARDINALITY
    # --------------------------------------------------

    print("\n2. INDEX VALIDATION")

    minute_index_total = sum(
        client.zcard(key) for key in minute_indexes
    )

    ip_index_total = sum(
        client.zcard(key) for key in ip_indexes
    )

    print(
        f"Indexed minute records: {minute_index_total:,}"
    )

    print(
        f"Indexed IP records: {ip_index_total:,}"
    )

    print(
        "Minute index:",
        "PASS" if minute_index_total == len(minute_keys)
        else "FAIL"
    )

    print(
        "IP index:",
        "PASS" if ip_index_total == len(ip_keys)
        else "FAIL"
    )

    # --------------------------------------------------
    # 3. READ ONE MINUTE RECORD
    # --------------------------------------------------

    print("\n3. SAMPLE MINUTE RECORD")

    if minute_keys:

        minute_key = minute_keys[0]
        minute_data = client.hgetall(minute_key)

        print("Key:", minute_key)
        print("Data:", minute_data)

        print(
            "Minute hash:",
            "PASS" if minute_data else "FAIL"
        )

    else:
        print("No minute records found.")

    # --------------------------------------------------
    # 4. READ ONE IP RECORD
    # --------------------------------------------------

    print("\n4. SAMPLE IP RECORD")

    if ip_keys:

        ip_key = ip_keys[0]
        ip_data = client.hgetall(ip_key)

        print("Key:", ip_key)
        print("Data:", ip_data)

        print(
            "IP hash:",
            "PASS" if ip_data else "FAIL"
        )

    else:
        print("No IP records found.")

    # --------------------------------------------------
    # 5. TOP 5 MOST ACTIVE IPS
    # --------------------------------------------------

    print("\n5. TOP 5 MOST ACTIVE IPS")

    if ip_indexes:

        index_key = ip_indexes[0]

        top_ips = client.zrevrange(
            index_key,
            0,
            4,
            withscores=True
        )

        for key, score in top_ips:
            print(f"{key} | flows={score:,.0f}")

    # --------------------------------------------------
    # 6. LATEST MINUTE
    # --------------------------------------------------

    print("\n6. LATEST MINUTE")

    if minute_indexes:

        index_key = minute_indexes[0]

        latest = client.zrevrange(
            index_key,
            0,
            0,
            withscores=True
        )

        if latest:
            key, timestamp = latest[0]

            print("Key:", key)
            print("Timestamp:", timestamp)
            print("Data:", client.hgetall(key))

    # --------------------------------------------------
    # 7. FINAL SUMMARY
    # --------------------------------------------------

    print("\n" + "=" * 60)
    print("VALIDATION FINISHED")
    print("=" * 60)


if __name__ == "__main__":
    main()
