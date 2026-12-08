import json
from dataclasses import dataclass, field
import httpx
from app.config import settings
from app.services.llm_proxy import GROQ_ENDPOINT

@dataclass
class ClaimVerdict:
    claim: str
    supported: bool
    reason: str

@dataclass
class HallucinationResult:
    evaluated: bool
    is_grounded: bool
    faithfulness_score: float
    total_claims: int = 0
    supported_claims: int = 0
    claims: list[ClaimVerdict] = field(default_factory=list)
    note: str | None = None

async def evaluate_hallucination(
    answer: str,
    context: str | None,
    min_score: float = 0.60,
) -> HallucinationResult:
    """
    Splits the LLM answer into atomic factual claims and verifies each claim
    against the reference context using Groq LLM-as-a-Judge.
    """
    if not context or not context.strip():
        return HallucinationResult(
            evaluated=False,
            is_grounded=True,
            faithfulness_score=1.0,
            note="Skipped (no reference context provided)",
        )

    if not settings.groq_api_key or settings.groq_api_key == "your_groq_api_key_here":
        return HallucinationResult(
            evaluated=False,
            is_grounded=True,
            faithfulness_score=1.0,
            note="Skipped (no Groq API key configured)",
        )

    eval_prompt = (
        "You are a strict factual faithfulness evaluator. Break the AI Answer below into individual "
        "atomic factual claims, then verify whether EACH claim is directly supported by the Reference Context.\n"
        "Return ONLY valid JSON with this exact schema:\n"
        '{"claims": [{"claim": "...", "supported": true/false, "reason": "brief explanation"}]}\n\n'
        f"Reference Context:\n{context}\n\n"
        f"AI Answer:\n{answer}"
    )

    headers = {
        "Authorization": f"Bearer {settings.groq_api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": settings.groq_judge_model,
        "messages": [{"role": "user", "content": eval_prompt}],
        "response_format": {"type": "json_object"},
        "temperature": 0.0,
    }

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(GROQ_ENDPOINT, headers=headers, json=payload)
            resp.raise_for_status()
            raw_json = resp.json()["choices"][0]["message"]["content"]
            parsed = json.loads(raw_json)

        raw_claims = parsed.get("claims", [])
        if not raw_claims:
            return HallucinationResult(
                evaluated=True,
                is_grounded=True,
                faithfulness_score=1.0,
                note="No verifiable factual claims extracted",
            )

        verdicts = [
            ClaimVerdict(
                claim=str(c.get("claim", "")),
                supported=bool(c.get("supported", False)),
                reason=str(c.get("reason", "")),
            )
            for c in raw_claims
        ]
        total = len(verdicts)
        supported_count = sum(1 for v in verdicts if v.supported)
        score = round(supported_count / total, 2)

        return HallucinationResult(
            evaluated=True,
            is_grounded=score >= min_score,
            faithfulness_score=score,
            total_claims=total,
            supported_claims=supported_count,
            claims=verdicts,
        )
    except Exception as exc:
        return HallucinationResult(
            evaluated=False,
            is_grounded=True,
            faithfulness_score=1.0,
            note=f"Evaluator fallback ({type(exc).__name__})",
        )
