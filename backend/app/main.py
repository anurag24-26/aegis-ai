import asyncio
import time
from contextlib import asynccontextmanager

import httpx
from fastapi import BackgroundTasks, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.config import settings
from app.guardrails.pii_redactor import redact_pii
from app.guardrails.injection import detect_prompt_injection, score_heuristics
from app.guardrails.hallucination import evaluate_hallucination
from app.services.llm_proxy import call_llm_upstream, close_http_client
from app.db.mongo import log_audit_event, get_dashboard_stats, close_mongo

VERSION = "0.6.0"


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield
    await close_http_client()
    close_mongo()


app = FastAPI(title=settings.app_name, version=VERSION,
              description="LLM Security Firewall & Hallucination Guardrail Proxy", lifespan=lifespan)

# BUG FIX: allow_origins=["*"] + allow_credentials=True lets any site make credentialed calls.
# No cookies are used, so credentials are off and origins are an explicit allow-list.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


class ChatRequest(BaseModel):
    prompt: str = Field(..., min_length=1)
    context: str | None = Field(default=None)


class ChatResponse(BaseModel):
    status: str
    response: str
    sanitized_prompt: str
    guardrails: dict
    telemetry: dict


def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 2)


@app.get("/health")
async def health_check():
    return {"status": "healthy", "service": settings.app_name, "version": VERSION}


@app.get("/v1/stats")
async def stats_endpoint():
    return await get_dashboard_stats()


@app.post("/v1/chat", response_model=ChatResponse)
async def chat_proxy(request: ChatRequest, background_tasks: BackgroundTasks):
    total_start = time.perf_counter()

    if not request.prompt.strip():
        raise HTTPException(400, "Prompt is empty.")
    if len(request.prompt) > settings.max_prompt_length:
        raise HTTPException(400, f"Prompt exceeds max length of {settings.max_prompt_length} characters.")
    # BUG FIX: context was unbounded (token-cost / DoS vector)
    if request.context and len(request.context) > settings.max_context_length:
        raise HTTPException(400, f"Context exceeds max length of {settings.max_context_length} characters.")

    guardrail_start = time.perf_counter()

    # 1. PII redaction on BOTH prompt and context (context used to go upstream un-redacted)
    pii_result = redact_pii(request.prompt)
    ctx_pii = redact_pii(request.context) if request.context else None
    safe_context = ctx_pii.redacted_text if ctx_pii else None
    pii_count = pii_result.redaction_count + (ctx_pii.redaction_count if ctx_pii else 0)
    pii_entities = list(dict.fromkeys(pii_result.entities_found + (ctx_pii.entities_found if ctx_pii else [])))

    # 2. Injection detection on prompt + indirect injection in RAG context (was never scanned)
    injection_result = await detect_prompt_injection(
        pii_result.redacted_text,
        threshold=settings.injection_risk_threshold,
        judge_min=settings.injection_judge_min_score,
    )
    if not injection_result.is_blocked and safe_context:
        ctx_score, ctx_rules = score_heuristics(safe_context)
        if ctx_score >= settings.injection_risk_threshold:
            injection_result.is_blocked = True
            injection_result.risk_score = max(injection_result.risk_score, ctx_score)
            injection_result.matched_rules += [f"CONTEXT:{r}" for r in ctx_rules]
            injection_result.detection_method = "indirect_context_injection"

    input_guardrail_ms = _ms(guardrail_start)

    base_log = dict(
        prompt=request.prompt,
        risk_score=injection_result.risk_score,
        matched_rules=injection_result.matched_rules,
        pii_redacted_count=pii_count,
        pii_entities=pii_entities,
        guardrail_latency_ms=input_guardrail_ms,
    )

    if injection_result.is_blocked:
        background_tasks.add_task(
            log_audit_event, **base_log, status="blocked_by_firewall", injection_blocked=True,
            hallucination_evaluated=False, is_grounded=True, faithfulness_score=1.0, model="blocked_pre_llm",
            total_latency_ms=input_guardrail_ms, total_tokens=0, estimated_cost_usd=0.0,
        )
        return JSONResponse(status_code=403, content={
            "status": "blocked_by_firewall",
            "reason": "Prompt injection or jailbreak attempt detected",
            "guardrails": {
                "injection_blocked": True,
                "risk_score": injection_result.risk_score,
                "detection_method": injection_result.detection_method,
                "matched_rules": injection_result.matched_rules,
                "pii_redacted_count": pii_count,
                "pii_entities": pii_entities,
            },
            "telemetry": {"guardrail_latency_ms": input_guardrail_ms},
        })

    # 3. Upstream LLM
    try:
        llm_res = await call_llm_upstream(pii_result.redacted_text, safe_context)
    except httpx.TimeoutException:
        raise HTTPException(504, "Upstream LLM provider timed out.")
    except httpx.HTTPStatusError as exc:
        raise HTTPException(502, f"Upstream LLM error: {exc.response.status_code}")
    except (httpx.RequestError, KeyError, IndexError, ValueError) as exc:
        # BUG FIX: DNS/connect errors and malformed JSON used to surface as raw 500s
        raise HTTPException(502, f"Upstream LLM failure ({type(exc).__name__})")

    # 4. Output guardrails: hallucination judge + output PII scan (run concurrently)
    output_start = time.perf_counter()
    hallucination_res, out_pii = await asyncio.gather(
        evaluate_hallucination(llm_res.text, safe_context, settings.hallucination_min_score),
        asyncio.to_thread(redact_pii, llm_res.text),
    )
    output_guardrail_ms = _ms(output_start)
    total_latency_ms = _ms(total_start)
    status = "passed" if hallucination_res.is_grounded else "flagged_hallucination"

    background_tasks.add_task(
        log_audit_event, **base_log, status=status, injection_blocked=False,
        hallucination_evaluated=hallucination_res.evaluated, is_grounded=hallucination_res.is_grounded,
        faithfulness_score=hallucination_res.faithfulness_score, model=llm_res.model,
        output_pii_redacted=out_pii.redaction_count, total_latency_ms=total_latency_ms,
        total_tokens=llm_res.total_tokens, estimated_cost_usd=llm_res.estimated_cost_usd,
    )

    return ChatResponse(
        status=status,
        response=out_pii.redacted_text,
        sanitized_prompt=pii_result.redacted_text,
        guardrails={
            "injection_blocked": False,
            "risk_score": injection_result.risk_score,
            "detection_method": injection_result.detection_method,
            "matched_rules": injection_result.matched_rules,
            "pii_redacted_count": pii_count,
            "pii_entities": pii_entities,
            "output_pii_redacted": out_pii.redaction_count,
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
            "output_guardrail_ms": output_guardrail_ms,
            "llm_latency_ms": llm_res.latency_ms,
            "total_latency_ms": total_latency_ms,
            "tokens": {"prompt": llm_res.prompt_tokens, "completion": llm_res.completion_tokens,
                       "total": llm_res.total_tokens},
            "estimated_cost_usd": llm_res.estimated_cost_usd,
        },
    )
