import time
from dataclasses import dataclass
import httpx
from app.config import settings

@dataclass
class LLMResponse:
    text: str
    model: str
    latency_ms: float
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    estimated_cost_usd: float

GROQ_ENDPOINT = "https://groq.com"

# Reference pricing for FinOps telemetry (Llama 3.3 70B: ~$0.59/1M in, ~$0.79/1M out)
INPUT_COST_PER_1M = 0.59
OUTPUT_COST_PER_1M = 0.79

def calculate_cost(prompt_tokens: int, completion_tokens: int) -> float:
    cost = (prompt_tokens / 1_000_000) * INPUT_COST_PER_1M + (
        completion_tokens / 1_000_000
    ) * OUTPUT_COST_PER_1M
    return round(cost, 6)

async def call_llm_upstream(sanitized_prompt: str, context: str | None = None) -> LLMResponse:
    """Forwards sanitized prompt to Groq API with timeout handling and telemetry."""
    if not settings.groq_api_key or settings.groq_api_key == "your_groq_api_key_here":
        return LLMResponse(
            text=f"[MOCK_GROQ_RESPONSE] Received safe prompt: '{sanitized_prompt}'",
            model="mock-groq-local",
            latency_ms=1.0,
            prompt_tokens=len(sanitized_prompt.split()),
            completion_tokens=10,
            total_tokens=len(sanitized_prompt.split()) + 10,
            estimated_cost_usd=0.0,
        )

    messages = []
    if context:
        messages.append({
            "role": "system",
            "content": f"Answer the user's question using ONLY the provided reference context.\n\nReference Context:\n{context}",
        })
    messages.append({"role": "user", "content": sanitized_prompt})

    headers = {
        "Authorization": f"Bearer {settings.groq_api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": settings.groq_primary_model,
        "messages": messages,
        "temperature": 0.2,
    }

    start = time.perf_counter()
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(GROQ_ENDPOINT, headers=headers, json=payload)
        resp.raise_for_status()
        data = resp.json()

    latency_ms = round((time.perf_counter() - start) * 1000, 2)

    answer_text = data["choices"][0]["message"]["content"]
    usage = data.get("usage", {})
    prompt_tokens = int(usage.get("prompt_tokens", 0))
    completion_tokens = int(usage.get("completion_tokens", 0))
    total_tokens = int(usage.get("total_tokens", prompt_tokens + completion_tokens))

    return LLMResponse(
        text=answer_text,
        model=settings.groq_primary_model,
        latency_ms=latency_ms,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
        estimated_cost_usd=calculate_cost(prompt_tokens, completion_tokens),
    )
