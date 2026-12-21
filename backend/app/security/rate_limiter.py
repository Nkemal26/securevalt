import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict

from fastapi import HTTPException, Request, status

from app.core.config import get_settings
from app.core.redis_client import get_redis_client


class RateLimiter:
    """
    Sliding-window rate limiter backed by Redis when available, with an automatic
    thread-safe in-memory fallback so protection remains active even if Redis is offline.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._memory_windows: Dict[str, Deque[float]] = defaultdict(deque)
        self._redis_unavailable_until: float = 0.0

    def reset(self) -> None:
        """Clears both in-memory and Redis rate-limit windows (used in isolated test fixtures)."""
        with self._lock:
            self._memory_windows.clear()
        if time.monotonic() >= self._redis_unavailable_until:
            try:
                client = get_redis_client()
                try:
                    keys = list(client.scan_iter(match="sv:rl:*", count=500))
                    if keys:
                        client.delete(*keys)
                finally:
                    client.close()
            except Exception:  # noqa: BLE001
                self._redis_unavailable_until = time.monotonic() + 30.0

    def check(self, key: str, *, max_requests: int, window_seconds: int = 60) -> None:
        settings = get_settings()
        if not settings.rate_limit_enabled:
            return

        now_mono = time.monotonic()
        # Attempt Redis first (with 30s circuit-breaker when offline)
        if now_mono >= self._redis_unavailable_until:
            try:
                client = get_redis_client()
                try:
                    redis_key = f"sv:rl:{key}"
                    current = client.incr(redis_key)
                    if current == 1:
                        client.expire(redis_key, window_seconds)
                    if current > max_requests:
                        ttl = max(1, int(client.ttl(redis_key)))
                        raise HTTPException(
                            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="Rate limit exceeded. Please try again later.",
                            headers={"Retry-After": str(ttl)},
                        )
                    return
                finally:
                    client.close()
            except HTTPException:
                raise
            except Exception:  # noqa: BLE001
                self._redis_unavailable_until = now_mono + 30.0

        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._memory_windows[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= max_requests:
                retry_after = max(1, int(window_seconds - (now - bucket[0])))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please try again later.",
                    headers={"Retry-After": str(retry_after)},
                )
            bucket.append(now)


rate_limiter = RateLimiter()


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def rate_limit_auth(request: Request) -> None:
    settings = get_settings()
    ip = get_client_ip(request)
    rate_limiter.check(
        f"auth:{request.url.path}:{ip}",
        max_requests=settings.rate_limit_auth_per_minute,
        window_seconds=60,
    )
