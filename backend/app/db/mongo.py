import hashlib
from datetime import datetime, timezone
from motor.motor_asyncio import AsyncIOMotorClient
from app.config import settings

_client: AsyncIOMotorClient | None = None
_memory_fallback_logs: list[dict] = []

def get_collection():
    """Returns MongoDB audit_logs collection if MONGODB_URI is configured."""
    global _client
    if not settings.mongodb_uri or settings.mongodb_uri == "your_mongodb_atlas_uri_here":
        return None
    if _client is None:
        _client = AsyncIOMotorClient(settings.mongodb_uri, serverSelectionTimeoutMS=3000)
    return _client["aegis_ai"]["audit_logs"]

def hash_prompt(prompt: str) -> str:
    """One-way SHA-256 hash so raw user prompts are never persisted."""
    return hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]

async def log_audit_event(
    prompt: str,
    status: str,
    injection_blocked: bool,
    risk_score: float,
    matched_rules: list[str],
    pii_redacted_count: int,
    pii_entities: list[str],
    hallucination_evaluated: bool,
    is_grounded: bool,
    faithfulness_score: float,
    model: str,
    guardrail_latency_ms: float,
    total_latency_ms: float,
    total_tokens: int,
    estimated_cost_usd: float,
) -> None:
    """Persists anonymized telemetry event to MongoDB Atlas (runs in BackgroundTasks)."""
    doc = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "prompt_hash": hash_prompt(prompt),
        "status": status,
        "injection_blocked": injection_blocked,
        "risk_score": risk_score,
        "matched_rules": matched_rules,
        "pii_redacted_count": pii_redacted_count,
        "pii_entities": pii_entities,
        "hallucination_evaluated": hallucination_evaluated,
        "is_grounded": is_grounded,
        "faithfulness_score": faithfulness_score,
        "model": model,
        "guardrail_latency_ms": guardrail_latency_ms,
        "total_latency_ms": total_latency_ms,
        "total_tokens": total_tokens,
        "estimated_cost_usd": estimated_cost_usd,
    }

    collection = get_collection()
    if collection is not None:
        try:
            await collection.insert_one(doc)
            return
        except Exception:
            pass  # Fall back to memory buffer if Atlas is unreachable

    _memory_fallback_logs.append(doc)

async def get_dashboard_stats() -> dict:
    """Aggregates metrics and recent audit logs for the Next.js /stats dashboard."""
    collection = get_collection()
    logs: list[dict] = []

    if collection is not None:
        try:
            cursor = collection.find({}, {"_id": 0}).sort("timestamp", -1).limit(500)
            logs = await cursor.to_list(length=500)
        except Exception:
            logs = list(reversed(_memory_fallback_logs))
    else:
        logs = list(reversed(_memory_fallback_logs))

    total_requests = len(logs)
    if total_requests == 0:
        return {
            "total_requests": 0,
            "threats_blocked": 0,
            "pii_redacted_total": 0,
            "hallucinations_flagged": 0,
            "avg_guardrail_latency_ms": 0.0,
            "avg_total_latency_ms": 0.0,
            "total_tokens": 0,
            "total_cost_usd": 0.0,
            "recent_logs": [],
        }

    threats_blocked = sum(1 for x in logs if x.get("injection_blocked"))
    pii_redacted_total = sum(int(x.get("pii_redacted_count", 0)) for x in logs)
    hallucinations_flagged = sum(
        1 for x in logs if x.get("hallucination_evaluated") and not x.get("is_grounded", True)
    )
    avg_guardrail_ms = round(
        sum(float(x.get("guardrail_latency_ms", 0.0)) for x in logs) / total_requests, 2
    )
    avg_total_ms = round(
        sum(float(x.get("total_latency_ms", 0.0)) for x in logs) / total_requests, 2
    )
    total_tokens = sum(int(x.get("total_tokens", 0)) for x in logs)
    total_cost_usd = round(sum(float(x.get("estimated_cost_usd", 0.0)) for x in logs), 6)

    return {
        "total_requests": total_requests,
        "threats_blocked": threats_blocked,
        "pii_redacted_total": pii_redacted_total,
        "hallucinations_flagged": hallucinations_flagged,
        "avg_guardrail_latency_ms": avg_guardrail_ms,
        "avg_total_latency_ms": avg_total_ms,
        "total_tokens": total_tokens,
        "total_cost_usd": total_cost_usd,
        "recent_logs": logs[:15],
    }
