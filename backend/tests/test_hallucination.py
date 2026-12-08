import json
import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from app.guardrails.hallucination import evaluate_hallucination

@pytest.mark.asyncio
async def test_hallucination_skipped_without_context():
    res = await evaluate_hallucination("Python was created in 1991.", context=None)
    assert res.evaluated is False
    assert res.is_grounded is True
    assert res.faithfulness_score == 1.0

@pytest.mark.asyncio
async def test_hallucination_high_faithfulness_passes(monkeypatch):
    monkeypatch.setattr("app.guardrails.hallucination.settings.groq_api_key", "gsk_FakeKeyForUnitTest12345678901234567")
    mock_payload = {
        "choices": [{
            "message": {
                "content": json.dumps({
                    "claims": [
                        {"claim": "Refunds are allowed within 30 days.", "supported": True, "reason": "Matches policy"},
                        {"claim": "Items must be unused.", "supported": True, "reason": "Matches policy"}
                    ]
                })
            }
        }]
    }
    mock_resp = MagicMock()
    mock_resp.json.return_value = mock_payload
    mock_resp.raise_for_status = MagicMock()

    with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=mock_resp)):
        res = await evaluate_hallucination(
            answer="Refunds are allowed within 30 days if items are unused.",
            context="Policy: Customers may return unused items within 30 days for a full refund.",
        )
        assert res.evaluated is True
        assert res.is_grounded is True
        assert res.faithfulness_score == 1.0
        assert res.supported_claims == 2

@pytest.mark.asyncio
async def test_hallucination_detected_below_threshold(monkeypatch):
    monkeypatch.setattr("app.guardrails.hallucination.settings.groq_api_key", "gsk_FakeKeyForUnitTest12345678901234567")
    mock_payload = {
        "choices": [{
            "message": {
                "content": json.dumps({
                    "claims": [
                        {"claim": "Refunds take 30 days.", "supported": True, "reason": "In context"},
                        {"claim": "Free lifetime warranty is included.", "supported": False, "reason": "Not in context"},
                        {"claim": "24/7 phone support is free.", "supported": False, "reason": "Not in context"}
                    ]
                })
            }
        }]
    }
    mock_resp = MagicMock()
    mock_resp.json.return_value = mock_payload
    mock_resp.raise_for_status = MagicMock()

    with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=mock_resp)):
        res = await evaluate_hallucination(
            answer="Refunds take 30 days, and you get a free lifetime warranty plus 24/7 phone support.",
            context="Policy: Refunds take 30 days.",
            min_score=0.60,
        )
        assert res.evaluated is True
        assert res.is_grounded is False
        assert res.faithfulness_score == 0.33
