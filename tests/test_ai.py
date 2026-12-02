from __future__ import annotations

import pytest
from pydantic import ValidationError

from llm_web_guard import ai
from llm_web_guard.models import AIModel, Finding


def make_finding() -> Finding:
    return Finding(
        rule_id="LWG003",
        title="LLM call has no output token limit",
        severity="medium",
        confidence="high",
        category="LLM06 · Unbounded consumption",
        path="app/api/chat/route.ts",
        line=10,
        evidence="client.chat.completions.create({ ... })",
        recommendation="Set max_tokens.",
    )


def test_parse_payload_accepts_plain_or_fenced_json() -> None:
    plain = """{
        "verdict": "confirmed",
        "confidence": 0.9,
        "rationale": "The call has no cap.",
        "remediation": ["Set max_tokens to 300."],
        "patch_hint": "max_tokens: 300"
    }"""

    assert ai._parse_payload(plain).verdict == "confirmed"
    assert ai._parse_payload(f"```json\n{plain}\n```").confidence == 0.9


def test_parse_payload_rejects_invalid_json() -> None:
    with pytest.raises(ValidationError):
        ai._parse_payload('{"verdict": "confirmed"}')


def test_review_uses_real_model_response_and_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ai._REVIEW_CACHE.clear()
    monkeypatch.setattr(
        ai, "choose_model", lambda provider, model: ("ollama", "test-model")
    )
    calls = {"count": 0}

    def fake_chat(
        provider: str,
        model: str,
        messages: list[dict[str, str]],
    ) -> tuple[str, int, int]:
        calls["count"] += 1
        return (
            """{
                "verdict": "confirmed",
                "confidence": 0.85,
                "rationale": "The call has no output cap.",
                "remediation": ["Set max_tokens."],
                "patch_hint": "max_tokens: 300"
            }""",
            123,
            45,
        )

    monkeypatch.setattr(ai, "_chat", fake_chat)
    finding = make_finding()

    first = ai.review_finding(finding, "const x = 1;", provider="ollama")
    second = ai.review_finding(finding, "const x = 1;", provider="ollama")

    assert first.verdict == "confirmed"
    assert first.provider == "ollama"
    assert first.model == "test-model"
    assert first.prompt_tokens == 123
    assert first.completion_tokens == 45
    assert second == first
    assert calls["count"] == 1


def test_openrouter_price_label() -> None:
    model = AIModel(
        id="example/model",
        name="Example",
        provider="openrouter",
        prompt_price=0.00000015,
        completion_price=0.0000006,
    )

    assert model.price_label() == "$0.15/$0.60 per 1M"
