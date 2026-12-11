
import json
import os
from datetime import datetime
from pathlib import Path

import redis
from dotenv import load_dotenv


# ============================================================
# CONFIGURATION
# ============================================================

load_dotenv()

REDIS_URL = os.getenv(
    "REDIS_URL",
    "redis://localhost:6379/0"
)

PREFIX = "iot:v1"

# New group: allows replaying historical events
# without modifying the old validated consumer results.
GROUP_NAME = "iot-minute-window-processors-v2"
CONSUMER_NAME = "historical-window-worker-1"

BATCH_SIZE = 100
BLOCK_MS = 1000

WINDOW_MINUTES = 5
WINDOW_SECONDS = WINDOW_MINUTES * 60

ALERT_THRESHOLD = 0.70
MIN_FLOWS_FOR_ALERT = 100

COUNTER_PREFIX = f"{PREFIX}:consumer:v2:minutes"
WINDOW_PREFIX = f"{PREFIX}:window:5m"
ALERT_STREAM = f"{PREFIX}:alerts:5m"


# ============================================================
# CONNECTION
# ============================================================

def connect_redis():

    client = redis.Redis.from_url(
        REDIS_URL,
        decode_responses=True,
        socket_timeout=5
    )

    client.ping()

    print("Redis connection successful.")

    return client


# ============================================================
# CREATE CONSUMER GROUP
# ============================================================

def create_consumer_group(client, stream_key):

    try:

        client.xgroup_create(
            name=stream_key,
            groupname=GROUP_NAME,
            id="0-0",
            mkstream=False
        )

        print(f"Consumer Group created: {stream_key}")

    except redis.exceptions.ResponseError as error:

        if "BUSYGROUP" in str(error):
            return

        raise


# ============================================================
# TIME WINDOW HELPERS
# ============================================================

def get_window_start(minute_value):

    timestamp = datetime.fromisoformat(
        minute_value.replace("Z", "+00:00")
    ).timestamp()

    return int(timestamp // WINDOW_SECONDS) * WINDOW_SECONDS


def get_window_key(scenario, window_start):

    return (
        f"{WINDOW_PREFIX}:"
        f"{scenario}:{window_start}"
    )


# ============================================================
# PROCESS EVENTS
# ============================================================

def process_events(client, stream_key, messages):

    if not messages:
        return 0

    scenario = None

    total_flows = 0.0
    malicious_flows = 0.0
    orig_ip_bytes = 0.0
    active_sources = 0.0

    last_minute = None

    windows = {}

    message_ids = []

    for message_id, fields in messages:

        scenario = fields["scenario"]
        minute = fields["minute"]

        flows = float(fields["flows"])
        malicious = float(fields["malicious_flows"])
        bytes_count = float(fields["orig_ip_bytes"])
        sources = float(fields["active_sources"])

        total_flows += flows
        malicious_flows += malicious
        orig_ip_bytes += bytes_count
        active_sources += sources

        last_minute = minute
        message_ids.append(message_id)

        # Identify the 5-minute window
        window_start = get_window_start(minute)

        window_id = str(window_start)

        if window_id not in windows:

            windows[window_id] = {
                "flows": 0.0,
                "malicious_flows": 0.0,
                "orig_ip_bytes": 0.0,
                "active_sources_minutes": 0.0
            }

        windows[window_id]["flows"] += flows

        windows[window_id]["malicious_flows"] += malicious

        windows[window_id]["orig_ip_bytes"] += bytes_count

        windows[window_id]["active_sources_minutes"] += sources

    counter_key = (
        f"{COUNTER_PREFIX}:{scenario}"
    )

    # Atomic update of counters, windows and acknowledgements
    pipe = client.pipeline(transaction=True)

    # Global scenario counters
    pipe.hincrby(
        counter_key,
        "processed_events",
        len(messages)
    )

    pipe.hincrbyfloat(
        counter_key,
        "total_flows",
        total_flows
    )

    pipe.hincrbyfloat(
        counter_key,
        "malicious_flows",
        malicious_flows
    )

    pipe.hincrbyfloat(
        counter_key,
        "orig_ip_bytes",
        orig_ip_bytes
    )

    pipe.hincrbyfloat(
        counter_key,
        "sum_active_sources",
        active_sources
    )

    pipe.hset(
        counter_key,
        "last_processed_minute",
        last_minute
    )

    # Update each 5-minute window
    for window_id, values in windows.items():

        window_start = int(window_id)

        window_key = get_window_key(
            scenario,
            window_start
        )

        window_end = window_start + WINDOW_SECONDS

        pipe.hset(
            window_key,
            mapping={
                "scenario": scenario,
                "window_start": datetime.fromtimestamp(
                    window_start
                ).astimezone().isoformat(),
                "window_end_timestamp": window_end,
                "window_minutes": WINDOW_MINUTES
            }
        )

        pipe.hincrbyfloat(
            window_key,
            "flows",
            values["flows"]
        )

        pipe.hincrbyfloat(
            window_key,
            "malicious_flows",
            values["malicious_flows"]
        )

        pipe.hincrbyfloat(
            window_key,
            "orig_ip_bytes",
            values["orig_ip_bytes"]
        )

        pipe.hincrbyfloat(
            window_key,
            "active_sources_minutes",
            values["active_sources_minutes"]
        )

    # Acknowledge only after the updates are included
    pipe.xack(
        stream_key,
        GROUP_NAME,
        *message_ids
    )

    pipe.execute()

    return len(messages)


# ============================================================
# FINALIZE WINDOWS AND GENERATE ALERTS
# ============================================================

FINALIZE_WINDOW_SCRIPT = """
local window_key = KEYS[1]
local alert_stream = KEYS[2]

local threshold = tonumber(ARGV[1])
local min_flows = tonumber(ARGV[2])

local flows = tonumber(
    redis.call('HGET', window_key, 'flows') or '0'
)

local malicious = tonumber(
    redis.call('HGET', window_key, 'malicious_flows') or '0'
)

if flows <= 0 then
    return 0
end

local ratio = malicious / flows

redis.call(
    'HSET',
    window_key,
    'malicious_ratio',
    ratio
)

redis.call(
    'HSET',
    window_key,
    'window_status',
    'completed'
)

if flows >= min_flows and ratio >= threshold then

    local created = redis.call(
        'HSETNX',
        window_key,
        'alert_generated',
        '1'
    )

    if created == 1 then

        redis.call(
            'XADD',
            alert_stream,
            '*',
            'scenario',
            redis.call('HGET', window_key, 'scenario'),
            'window_key',
            window_key,
            'flows',
            tostring(flows),
            'malicious_flows',
            tostring(malicious),
            'malicious_ratio',
            tostring(ratio),
            'severity',
            'HIGH',
            'message',
            'High malicious traffic detected'
        )

        return 1
    end
end

return 0
"""


def finalize_windows(client, scenario):

    print("\nFinalizing 5-minute windows...")

    pattern = f"{WINDOW_PREFIX}:{scenario}:*"

    finalized = 0
    alerts_created = 0

    for window_key in client.scan_iter(match=pattern):

        result = client.eval(
            FINALIZE_WINDOW_SCRIPT,
            2,
            window_key,
            ALERT_STREAM,
            ALERT_THRESHOLD,
            MIN_FLOWS_FOR_ALERT
        )

        finalized += 1
        alerts_created += int(result)

    print(f"Completed windows: {finalized:,}")
    print(f"New alerts generated: {alerts_created:,}")


# ============================================================
# CONSUME ONE STREAM
# ============================================================

def consume_stream(client, stream_key):

    create_consumer_group(client, stream_key)

    processed = 0

    print("Checking pending events...")

    # --------------------------------------------------------
    # 1. RECOVER PENDING EVENTS
    # --------------------------------------------------------

    while True:

        response = client.xreadgroup(
            groupname=GROUP_NAME,
            consumername=CONSUMER_NAME,
            streams={stream_key: "0"},
            count=BATCH_SIZE
        )

        if not response:
            break

        messages = []

        for current_stream, batch in response:
            messages.extend(batch)

        if not messages:
            break

        count = process_events(
            client,
            stream_key,
            messages
        )

        if count == 0:
            break

        processed += count

        print(
            f"Pending events processed: {processed:,}"
        )

    # --------------------------------------------------------
    # 2. CONSUME NEW EVENTS
    # --------------------------------------------------------

    print("Reading new events...")

    while True:

        response = client.xreadgroup(
            groupname=GROUP_NAME,
            consumername=CONSUMER_NAME,
            streams={stream_key: ">"},
            count=BATCH_SIZE,
            block=BLOCK_MS
        )

        if not response:
            break

        for current_stream, messages in response:

            if not messages:
                continue

            count = process_events(
                client,
                current_stream,
                messages
            )

            processed += count

            print(
                f"Events processed: {processed:,}"
            )

    return processed


# ============================================================
# DISPLAY RESULTS
# ============================================================

def display_scenario_results(client, scenario):

    counter_key = (
        f"{COUNTER_PREFIX}:{scenario}"
    )

    stats = client.hgetall(counter_key)

    print("\nScenario counters:")

    print(
        f"Processed events: "
        f"{stats.get('processed_events', 0)}"
    )

    print(
        f"Total flows: "
        f"{stats.get('total_flows', 0)}"
    )

    print(
        f"Malicious flows: "
        f"{stats.get('malicious_flows', 0)}"
    )

    print(
        f"Bytes: "
        f"{stats.get('orig_ip_bytes', 0)}"
    )

    print(
        f"Sum active sources: "
        f"{stats.get('sum_active_sources', 0)}"
    )

    print(
        f"Last processed minute: "
        f"{stats.get('last_processed_minute', 'N/A')}"
    )


def display_alerts(client):

    print("\n" + "=" * 65)
    print("                    GENERATED ALERTS")
    print("=" * 65)

    alerts = client.xrange(ALERT_STREAM)

    if not alerts:

        print("No high malicious traffic alerts detected.")

        return

    print(f"Total alerts: {len(alerts):,}")

    for alert_id, fields in alerts:

        print("\n" + "-" * 65)

        print(f"Alert ID: {alert_id}")
        print(f"Scenario: {fields['scenario']}")
        print(f"Flows: {fields['flows']}")
        print(f"Malicious flows: {fields['malicious_flows']}")

        ratio = float(fields["malicious_ratio"]) * 100

        print(f"Malicious ratio: {ratio:.2f}%")

        print(f"Severity: {fields['severity']}")
        print(f"Message: {fields['message']}")


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 65)
    print("       IOT SENTINEL - TEMPORAL REDIS PROCESSOR")
    print("=" * 65)

    print(f"Window duration: {WINDOW_MINUTES} minutes")
    print(f"Alert threshold: {ALERT_THRESHOLD * 100:.0f}%")
    print(f"Minimum flows: {MIN_FLOWS_FOR_ALERT}")

    client = connect_redis()

    stream_pattern = (
        f"{PREFIX}:stream:minutes:*"
    )

    stream_keys = sorted(
        client.scan_iter(match=stream_pattern)
    )

    print(f"\nStreams discovered: {len(stream_keys)}")

    total_processed = 0

    for index, stream_key in enumerate(
        stream_keys,
        start=1
    ):

        print("\n" + "=" * 65)

        print(
            f"Stream {index}/{len(stream_keys)}: "
            f"{stream_key}"
        )

        count = consume_stream(
            client,
            stream_key
        )

        total_processed += count

        scenario = stream_key.split(":")[-1]

        # Finalize only after the scenario stream has been consumed
        finalize_windows(
            client,
            scenario
        )

        display_scenario_results(
            client,
            scenario
        )

        print(
            f"\nStream finished. "
            f"Events processed: {count:,}"
        )

    # --------------------------------------------------------
    # FINAL SUMMARY
    # --------------------------------------------------------

    print("\n" + "=" * 65)
    print("                  PROCESSING COMPLETED")
    print("=" * 65)

    print(f"Streams processed: {len(stream_keys)}")
    print(f"New events consumed: {total_processed:,}")

    display_alerts(client)

    print("\nConsumer Group information:")

    for stream_key in stream_keys:

        groups = client.xinfo_groups(stream_key)

        for group in groups:

            if group["name"] == GROUP_NAME:

                print(f"\n{stream_key}")

                print(
                    f"  Pending: {group['pending']}"
                )

                print(
                    f"  Consumers: {group['consumers']}"
                )

                print(
                    f"  Lag: {group.get('lag', 'N/A')}"
                )

    print("\nTemporal processing completed successfully.")

    client.close()


if __name__ == "__main__":
    main()
