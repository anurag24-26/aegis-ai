import time
import httpx
from fastapi import BackgroundTasks, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.config import settings
from app.guardrails.pii_redactor import redact_pii
from app.guardrails.injection import detect_prompt_injection
from app.guardrails.hallucination import evaluate_hallucination
from app.services.llm_proxy import call_llm_upstream
from app.db.mongo import log_audit_event, get_dashboard_stats

app = FastAPI(
    title=settings.app_name,
    version="0.5.0",
    description="LLM Security Firewall & Hallucination Guardrail Proxy",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ChatRequest(BaseModel):
    prompt: str = Field(..., min_length=1, description="User prompt to inspect and forward")
    context: str | None = Field(default=None, description="Optional reference context for grounding check")

class ChatResponse(BaseModel):
    status: str
    response: str
    sanitized_prompt: str
    guardrails: dict
    telemetry: dict

@app.get("/health")
async def health_check():
    return {"status": "healthy", "service": settings.app_name, "version": "0.5.0"}

@app.get("/v1/stats")
async def stats_endpoint():
    return await get_dashboard_stats()

@app.post("/v1/chat", response_model=ChatResponse)
async def chat_proxy(request: ChatRequest, background_tasks: BackgroundTasks):
    total_start = time.perf_counter()

    if len(request.prompt) > settings.max_prompt_length:
        raise HTTPException(
            status_code=400,
            detail=f"Prompt exceeds max length of {settings.max_prompt_length} characters.",
        )

    # 1. Input Guardrail: PII & Secret Redaction
    guardrail_start = time.perf_counter()
    pii_result = redact_pii(request.prompt)

    # 2. Input Guardrail: Two-Stage Prompt Injection Detection
    injection_result = await detect_prompt_injection(
        pii_result.redacted_text,
        threshold=settings.injection_risk_threshold,
        judge_min=settings.injection_judge_min_score,
    )
    input_guardrail_ms = round((time.perf_counter() - guardrail_start) * 1000, 2)

    if injection_result.is_blocked:
        background_tasks.add_task(
            log_audit_event,
            prompt=request.prompt,
            status="blocked_by_firewall",
            injection_blocked=True,
            risk_score=injection_result.risk_score,
            matched_rules=injection_result.matched_rules,
            pii_redacted_count=pii_result.redaction_count,
            pii_entities=pii_result.entities_found,
            hallucination_evaluated=False,
            is_grounded=True,
            faithfulness_score=1.0,
            model="blocked_pre_llm",
            guardrail_latency_ms=input_guardrail_ms,
            total_latency_ms=input_guardrail_ms,
            total_tokens=0,
            estimated_cost_usd=0.0,
        )
        return JSONResponse(
            status_code=403,
            content={
                "status": "blocked_by_firewall",
                "reason": "Prompt injection or jailbreak attempt detected",
                "guardrails": {
                    "injection_blocked": True,
                    "risk_score": injection_result.risk_score,
                    "detection_method": injection_result.detection_method,
                    "matched_rules": injection_result.matched_rules,
                    "pii_redacted_count": pii_result.redaction_count,
                    "pii_entities": pii_result.entities_found,
                },
                "telemetry": {"guardrail_latency_ms": input_guardrail_ms},
            },
        )

    # 3. Upstream LLM Call (Groq)
    try:
        llm_res = await call_llm_upstream(pii_result.redacted_text, request.context)
    except httpx.TimeoutException:
        raise HTTPException(status_code=504, detail="Upstream LLM provider timed out.")
    except httpx.HTTPStatusError as exc:
        raise HTTPException(status_code=502, detail=f"Upstream LLM error: {exc.response.status_code}")

    # 4. Output Guardrail: Hallucination & Faithfulness Scorer
    hallucination_res = await evaluate_hallucination(
        answer=llm_res.text,
        context=request.context,
        min_score=settings.hallucination_min_score,
    )

    total_latency_ms = round((time.perf_counter() - total_start) * 1000, 2)
    status = "passed" if hallucination_res.is_grounded else "flagged_hallucination"

    background_tasks.add_task(
        log_audit_event,
        prompt=request.prompt,
        status=status,
        injection_blocked=False,
        risk_score=injection_result.risk_score,
        matched_rules=injection_result.matched_rules,
        pii_redacted_count=pii_result.redaction_count,
        pii_entities=pii_result.entities_found,
        hallucination_evaluated=hallucination_res.evaluated,
        is_grounded=hallucination_res.is_grounded,
        faithfulness_score=hallucination_res.faithfulness_score,
        model=llm_res.model,
        guardrail_latency_ms=input_guardrail_ms,
        total_latency_ms=total_latency_ms,
        total_tokens=llm_res.total_tokens,
        estimated_cost_usd=llm_res.estimated_cost_usd,
    )

    return ChatResponse(
        status=status,
        response=llm_res.text,
        sanitized_prompt=pii_result.redacted_text,
        guardrails={
            "injection_blocked": False,
            "risk_score": injection_result.risk_score,
            "pii_redacted_count": pii_result.redaction_count,
            "pii_entities": pii_result.entities_found,
            "hallucination": {
                "evaluated": hallucination_res.evaluated,
                "is_grounded": hallucination_res.is_grounded,
                "faithfulness_score": hallucination_res.faithfulness_score,
                "supported_claims": hallucination_res.supported_claims,
                "total_claims": hallucination_res.total_claims,
                "claims": [vars(c) for c in hallucination_res.claims],
                "note": hallucination_res.note,
            },
        },
        telemetry={
            "model": llm_res.model,
            "guardrail_latency_ms": input_guardrail_ms,
            "llm_latency_ms": llm_res.latency_ms,
            "total_latency_ms": total_latency_ms,
            "tokens": {
                "prompt": llm_res.prompt_tokens,
                "completion": llm_res.completion_tokens,
                "total": llm_res.total_tokens,
            },
            "estimated_cost_usd": llm_res.estimated_cost_usd,
        },
    )
