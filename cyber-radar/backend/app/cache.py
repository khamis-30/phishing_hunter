import json
import time
from functools import lru_cache
from typing import Any

import redis

from .config import get_settings

CHANNEL = "radar:live"

# Counts a hit in a fixed window and returns (count, seconds left).
_WINDOW = """
local n = redis.call('INCRBY', KEYS[1], ARGV[2])
if n == tonumber(ARGV[2]) then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return {n, redis.call('TTL', KEYS[1])}
"""


@lru_cache
def get_redis() -> redis.Redis:
    return redis.Redis.from_url(get_settings().redis_url, decode_responses=True)


def hit(key: str, window_seconds: int, amount: int = 1) -> tuple[int, int]:
    count, ttl = get_redis().eval(_WINDOW, 1, f"rate:{key}", window_seconds, amount)
    return int(count), max(int(ttl), 1)


def wait_for_slot(key: str, limit: int, window_seconds: int, max_wait: float) -> bool:
    """Take a slot in a shared limit, waiting for the next window if that is soon enough."""
    deadline = time.monotonic() + max_wait
    while True:
        count, ttl = hit(key, window_seconds)
        if count <= limit:
            return True
        if time.monotonic() + ttl > deadline:
            return False
        time.sleep(ttl)


def publish(kind: str, **data: Any) -> None:
    """Tell connected browsers that something changed. Losing a message only delays a refresh."""
    try:
        get_redis().publish(CHANNEL, json.dumps({"type": kind, **data}, default=str))
    except redis.RedisError:
        pass
