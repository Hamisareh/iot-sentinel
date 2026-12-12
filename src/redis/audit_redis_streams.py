
import os
import math
from pathlib import Path

import pandas as pd
import redis
from dotenv import load_dotenv


# ============================================================
# CONFIGURATION
# ============================================================

load_dotenv()

EXPORT_DIR = Path(
    os.getenv(
        "EXPORT_DIR",
        r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\export"
    )
)

PARQUET_FILE = EXPORT_DIR / "minute_stats.parquet"

REDIS_URL = os.getenv(
    "REDIS_URL",
    "redis://localhost:6379/0"
)

PREFIX = "iot:v1"
GROUP_NAME = "iot-minute-processors"

NUMERIC_FIELDS = [
    "total_flows",
    "malicious_flows",
    "orig_ip_bytes",
    "sum_active_sources",
]

TOLERANCE = 1e-6


# ============================================================
# HELPERS
# ============================================================

def to_float(value):
    """Convert a Redis value into float."""
    if value is None:
        return 0.0

    return float(value)


def compare_values(expected, actual):
    """Compare numeric values with a small tolerance."""
    return math.isclose(
        float(expected),
        float(actual),
        rel_tol=1e-9,
        abs_tol=TOLERANCE
    )


# ============================================================
# MAIN AUDIT
# ============================================================

def main():

    print("=" * 65)
    print("       IOT SENTINEL - REDIS STREAMS AUDIT")
    print("=" * 65)

    # --------------------------------------------------------
    # 1. Check source Parquet
    # --------------------------------------------------------

    if not PARQUET_FILE.exists():
        raise FileNotFoundError(
            f"Source file not found: {PARQUET_FILE}"
        )

    print("\nStep 1/5: Reading reference Parquet...")

    df = pd.read_parquet(PARQUET_FILE)

    required_columns = {
        "scenario",
        "minute",
        "flows",
        "malicious_flows",
        "orig_ip_bytes",
        "active_sources",
    }

    missing_columns = required_columns - set(df.columns)

    if missing_columns:
        raise ValueError(
            f"Missing columns in Parquet: {missing_columns}"
        )

    print(f"Source rows: {len(df):,}")
    print(f"Scenarios: {df['scenario'].nunique():,}")

    # --------------------------------------------------------
    # 2. Calculate expected values from source
    # --------------------------------------------------------

    print("\nStep 2/5: Calculating expected statistics...")

    expected = (
        df.groupby("scenario")
        .agg(
            expected_events=("minute", "count"),
            total_flows=("flows", "sum"),
            malicious_flows=("malicious_flows", "sum"),
            orig_ip_bytes=("orig_ip_bytes", "sum"),
            sum_active_sources=("active_sources", "sum"),
        )
    )

    # --------------------------------------------------------
    # 3. Connect to Redis
    # --------------------------------------------------------

    print("\nStep 3/5: Connecting to Redis...")

    client = redis.Redis.from_url(
        REDIS_URL,
        decode_responses=True
    )

    client.ping()

    print("Redis connection: SUCCESS")

    # --------------------------------------------------------
    # 4. Audit every scenario
    # --------------------------------------------------------

    print("\nStep 4/5: Auditing Redis Streams and counters...")

    global_pass = True
    total_expected_events = 0
    total_stream_events = 0
    total_processed_events = 0

    for scenario, row in expected.iterrows():

        stream_key = (
            f"{PREFIX}:stream:minutes:{scenario}"
        )

        counter_key = (
            f"{PREFIX}:consumer:minutes:{scenario}"
        )

        expected_events = int(row["expected_events"])

        total_expected_events += expected_events

        # -----------------------------------------------
        # Stream length
        # -----------------------------------------------

        stream_length = client.xlen(stream_key)

        total_stream_events += stream_length

        stream_ok = stream_length == expected_events

        # -----------------------------------------------
        # Consumer counters
        # -----------------------------------------------

        counters = client.hgetall(counter_key)

        processed_events = int(
            counters.get("processed_events", 0)
        )

        total_processed_events += processed_events

        processed_ok = processed_events == expected_events

        # -----------------------------------------------
        # Numeric comparisons
        # -----------------------------------------------

        numeric_checks = {}

        for field in NUMERIC_FIELDS:

            expected_value = float(row[field])

            actual_value = to_float(
                counters.get(field)
            )

            numeric_checks[field] = compare_values(
                expected_value,
                actual_value
            )

        numeric_ok = all(numeric_checks.values())

        # -----------------------------------------------
        # Consumer Group status
        # -----------------------------------------------

        groups = client.xinfo_groups(stream_key)

        group_info = next(
            (
                group for group in groups
                if group.get("name") == GROUP_NAME
            ),
            None
        )

        if group_info is None:
            pending = None
            lag = None
            group_ok = False
        else:
            pending = int(group_info.get("pending", 0))

            raw_lag = group_info.get("lag")
            lag = None if raw_lag is None else int(raw_lag)

            group_ok = (
                pending == 0
                and (lag is None or lag == 0)
            )

        # -----------------------------------------------
        # Scenario result
        # -----------------------------------------------

        scenario_ok = (
            stream_ok
            and processed_ok
            and numeric_ok
            and group_ok
        )

        if not scenario_ok:
            global_pass = False

        status = "PASS" if scenario_ok else "FAIL"

        print("\n" + "-" * 65)
        print(f"Scenario: {scenario}")
        print(f"Status: {status}")

        print(
            f"Events: expected={expected_events:,} "
            f"| stream={stream_length:,} "
            f"| processed={processed_events:,}"
        )

        print(
            f"Pending: {pending} | Lag: {lag}"
        )

        print("Numeric checks:")

        for field in NUMERIC_FIELDS:

            expected_value = float(row[field])

            actual_value = to_float(
                counters.get(field)
            )

            check_status = (
                "PASS"
                if numeric_checks[field]
                else "FAIL"
            )

            print(
                f"  {field}: {check_status} "
                f"(expected={expected_value:,.2f}, "
                f"actual={actual_value:,.2f})"
            )

    # --------------------------------------------------------
    # 5. Global summary
    # --------------------------------------------------------

    print("\n" + "=" * 65)
    print("                    GLOBAL AUDIT")
    print("=" * 65)

    print(
        f"Expected events : {total_expected_events:,}"
    )

    print(
        f"Stream events   : {total_stream_events:,}"
    )

    print(
        f"Processed events: {total_processed_events:,}"
    )

    print(
        f"Scenarios       : {len(expected):,}"
    )

    print("-" * 65)

    if (
        total_expected_events != total_stream_events
        or total_expected_events != total_processed_events
    ):
        global_pass = False

    if global_pass:
        print("REDIS STREAMS AUDIT: PASS")
        print("All scenarios match the reference Parquet.")
    else:
        print("REDIS STREAMS AUDIT: FAIL")
        print("Some inconsistencies were detected.")

    print("=" * 65)

    client.close()

    if not global_pass:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
