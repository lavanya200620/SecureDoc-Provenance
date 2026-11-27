from abc import ABC, abstractmethod
from collections import defaultdict, deque
import threading
import time

from fastapi import HTTPException, Request, status


class RateLimiterBackend(ABC):
    """Interface for authentication rate limiting.

    Single-worker development uses SlidingWindowRateLimiter (in-memory).
    Multi-worker production deployments must use a shared Redis backend or
    upstream API gateway (e.g., Nginx/Envoy/Cloudflare) rate limiting so limits
    are enforced consistently across all worker processes.
    """

    @abstractmethod
    def check(self, request: Request, *, scope: str) -> None:
        """Raise HTTP 429 if the caller exceeds the configured rate limit."""


class SlidingWindowRateLimiter(RateLimiterBackend):
    """Thread-safe in-memory sliding-window rate limiter (single-worker only)."""

    def __init__(self, *, max_attempts: int = 10, window_seconds: int = 60) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, request: Request, *, scope: str) -> None:
        client_ip = request.client.host if request.client else "unknown"
        key = f"{scope}:{client_ip}"
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            q = self._buckets[key]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_attempts:
                retry_after = max(1, int(self.window_seconds - (now - q[0])))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many authentication attempts. Please retry later.",
                    headers={"Retry-After": str(retry_after)},
                )
            q.append(now)

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


auth_rate_limiter = SlidingWindowRateLimiter(max_attempts=15, window_seconds=60)
