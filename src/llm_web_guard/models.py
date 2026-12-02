from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["high", "medium", "low"]
Verdict = Literal["confirmed", "likely_false_positive", "needs_review"]


class Rule(BaseModel):
    id: str
    title: str
    severity: Severity
    category: str
    description: str
    recommendation: str
    references: list[str] = Field(default_factory=list)


class AIReview(BaseModel):
    verdict: Verdict
    confidence: float = Field(ge=0, le=1)
    rationale: str
    remediation: list[str] = Field(default_factory=list)
    patch_hint: str | None = None
    provider: str
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    category: str
    path: str
    line: int
    column: int = 1
    evidence: str
    recommendation: str
    references: list[str] = Field(default_factory=list)
    ai_review: AIReview | None = None


class Report(BaseModel):
    root: str
    files_scanned: int
    ai_files: int
    findings: list[Finding]
    duration_ms: int
    ai_reviewed: int = 0
    suppressed: int = 0
    baseline_suppressed: int = 0

    @property
    def ai_prompt_tokens(self) -> int:
        return sum(
            finding.ai_review.prompt_tokens
            for finding in self.findings
            if finding.ai_review
        )

    @property
    def ai_completion_tokens(self) -> int:
        return sum(
            finding.ai_review.completion_tokens
            for finding in self.findings
            if finding.ai_review
        )

    @property
    def summary(self) -> dict[str, int]:
        counts = {
            severity: 0 for severity in ("critical", "high", "medium", "low", "info")
        }
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def has_at_least(self, severity: Severity) -> bool:
        order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        threshold = order[severity]
        return any(order[finding.severity] >= threshold for finding in self.findings)


class AIModel(BaseModel):
    id: str
    name: str
    provider: Literal["ollama", "openrouter"]
    prompt_price: float | None = None
    completion_price: float | None = None
    context_length: int | None = None

    def price_label(self) -> str:
        if self.provider == "ollama":
            return "local"
        if self.prompt_price is None or self.completion_price is None:
            return "unknown"
        return f"${self.prompt_price * 1_000_000:.2f}/${self.completion_price * 1_000_000:.2f} per 1M"


class AIReviewPayload(BaseModel):
    verdict: Verdict
    confidence: float = Field(ge=0, le=1)
    rationale: str
    remediation: list[str] = Field(default_factory=list)
    patch_hint: str | None = None


JsonDict = dict[str, Any]
