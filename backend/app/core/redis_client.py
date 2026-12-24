import json
import time
import redis.asyncio as redis
from app.config import settings

redis_client = redis.from_url(settings.REDIS_URL, decode_responses=True)
_mem_fallback: dict[str, tuple[float, dict]] = {}


async def check_rate_limit(key: str, limit: int = 10, window_sec: int = 60) -> bool:
    try:
        count = await redis_client.incr(key)
        if count == 1:
            await redis_client.expire(key, window_sec)
        return count <= limit
    except Exception:
        return True


async def set_ephemeral(key: str, data: dict, ttl_sec: int = 180) -> None:
    try:
        await redis_client.setex(key, ttl_sec, json.dumps(data))
    except Exception:
        _mem_fallback[key] = (time.time() + ttl_sec, data)


async def pop_ephemeral(key: str) -> dict | None:
    try:
        raw = await redis_client.getdel(key)
        return json.loads(raw) if raw else None
    except Exception:
        item = _mem_fallback.pop(key, None)
        if not item or item[0] < time.time():
            return None
        return item[1]


async def store_auth_code(code: str, data: dict, ttl_sec: int = 120) -> None:
    await set_ephemeral(f"oauth:code:{code}", data, ttl_sec)


async def consume_auth_code(code: str) -> dict | None:
    return await pop_ephemeral(f"oauth:code:{code}")