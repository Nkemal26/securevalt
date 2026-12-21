from typing import Any, Dict

import redis

from app.core.config import get_settings


def get_redis_client() -> redis.Redis:
    settings = get_settings()
    return redis.Redis.from_url(
        settings.redis_url,
        decode_responses=True,
        socket_connect_timeout=2,
        socket_timeout=2,
    )


def check_redis_health() -> Dict[str, Any]:
    """Performs a real Redis PING command and reports live status."""
    client = get_redis_client()
    try:
        pong = client.ping()
        info = client.info(section="server")
        return {
            "status": "connected" if pong else "degraded",
            "redis_version": info.get("redis_version"),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "unavailable",
            "error": str(exc),
        }
    finally:
        client.close()
