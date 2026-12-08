import hashlib
import hmac
from collections import deque
from datetime import datetime, timezone
from motor.motor_asyncio import AsyncIOMotorClient
from app.config import settings

_client: AsyncIOMotorClient | None = None
# BUG FIX: plain list grew forever without Mongo -> memory leak
_memory_fallback_logs: deque[dict] = deque(maxlen=1000)


def get_collection():
    global _client
    if not settings.mongodb_uri or settings.mongodb_uri == "your_mongodb_atlas_uri_here":
        return None
    if _client is None:
        _client = AsyncIOMotorClient(settings.mongodb_uri, serverSelectionTimeoutMS=3000)
    return _client["aegis_ai"]["audit_logs"]


def close_mongo() -> None:
    global _client
    if _client is not None:
        _client.close()
    _client = None


def hash_prompt(prompt: str) -> str:
    """Keyed HMAC-SHA256. A plain SHA-256 of a short prompt like 'my number is 98xxxxxxxx'
    can be brute-forced back to the raw PII; a secret key prevents that."""
    return hmac.new(settings.audit_hash_secret.encode(), prompt.encode("utf-8"), hashlib.sha256).hexdigest()[:16]


async def log_audit_event(prompt: str, **fields) -> None:
    doc = {"timestamp": datetime.now(timezone.utc), "prompt_hash": hash_prompt(prompt), **fields}
    collection = get_collection()
    if collection is not None:
        try:
            await collection.insert_one(dict(doc))  # copy: insert_one mutates with _id
            return
        except Exception:
            pass
    _memory_fallback_logs.append(doc)


def _serialize(log: dict) -> dict:
    out = {k: v for k, v in log.items() if k != "_id"}
    if isinstance(out.get("timestamp"), datetime):
        out["timestamp"] = out["timestamp"].isoformat()
    return out


async def get_dashboard_stats(window: int = 500) -> dict:
    collection = get_collection()
    logs: list[dict] = []
    if collection is not None:
        try:
            logs = await collection.find({}, {"_id": 0}).sort("timestamp", -1).limit(window).to_list(length=window)
        except Exception:
            logs = list(reversed(_memory_fallback_logs))[:window]
    else:
        logs = list(reversed(_memory_fallback_logs))[:window]

    n = len(logs)
    if n == 0:
        return {"total_requests": 0, "threats_blocked": 0, "pii_redacted_total": 0, "hallucinations_flagged": 0,
                "avg_guardrail_latency_ms": 0.0, "avg_total_latency_ms": 0.0, "total_tokens": 0,
                "total_cost_usd": 0.0, "window": window, "recent_logs": []}

    return {
        "total_requests": n,  # note: over the last `window` events
        "threats_blocked": sum(1 for x in logs if x.get("injection_blocked")),
        "pii_redacted_total": sum(int(x.get("pii_redacted_count", 0)) for x in logs),
        "hallucinations_flagged": sum(1 for x in logs if x.get("hallucination_evaluated") and not x.get("is_grounded", True)),
        "avg_guardrail_latency_ms": round(sum(float(x.get("guardrail_latency_ms", 0)) for x in logs) / n, 2),
        "avg_total_latency_ms": round(sum(float(x.get("total_latency_ms", 0)) for x in logs) / n, 2),
        "total_tokens": sum(int(x.get("total_tokens", 0)) for x in logs),
        "total_cost_usd": round(sum(float(x.get("estimated_cost_usd", 0)) for x in logs), 6),
        "window": window,
        "recent_logs": [_serialize(x) for x in logs[:15]],
    }
