
import os
from pathlib import Path

from dotenv import load_dotenv
import redis
from redis.exceptions import RedisError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

REDIS_URL = os.getenv(
    "REDIS_URL",
    "redis://localhost:6379/0"
)


def get_redis_client():
    """Create and return a Redis client."""
    return redis.Redis.from_url(
        REDIS_URL,
        decode_responses=True,
        socket_connect_timeout=5,
    )


def test_connection():
    """Test Redis connectivity and return basic server information."""
    client = None

    try:
        client = get_redis_client()
        ping_result = client.ping()
        info = client.info("server")

        return {
            "connected": bool(ping_result),
            "redis_version": info.get("redis_version", "Unknown"),
            "database": int(REDIS_URL.rsplit("/", 1)[-1]),
            "message": "Redis connection successful",
        }

    except (RedisError, ValueError, OSError) as error:
        return {
            "connected": False,
            "message": str(error),
        }

    finally:
        if client is not None:
            client.close()
